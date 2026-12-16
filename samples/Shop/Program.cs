using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using PutridParrot.Permissions;
using PutridParrot.Permissions.AspNetCore;
using PutridParrot.Permissions.EntityFrameworkCore;
using Shop;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<ShopDbContext>(o => o.UseSqlite("Data Source=shop.db"));
builder.Services.AddPermissions(p => p
        .Define(typeof(ProductPermissions))
        .Define(typeof(DocumentPermissions))
        .Define(typeof(InvoicePermissions))
        .Define(typeof(AdminPermissions))
        .Record<Invoice>("invoice", id: invoice => invoice.Id, company: invoice => invoice.CompanyId))
    .AddEntityFrameworkStore<ShopDbContext>()
    .SubjectFromClaims(companyClaim: "company_id");

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o =>
{
    o.Cookie.SameSite = SameSiteMode.Strict;
    // This is an API, so answer with a status and not a redirect to a sign-in page.
    o.Events.OnRedirectToLogin = context => { context.Response.StatusCode = 401; return Task.CompletedTask; };
    o.Events.OnRedirectToAccessDenied = context => { context.Response.StatusCode = 403; return Task.CompletedTask; };
});

var app = builder.Build();
await Demo.ResetAsync(app.Services);

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

// DEMO ONLY: signs anyone in as anyone, with no password, so that you can compare users. Never do this in a real app.
app.MapGet("/demo/users", () => Demo.Users.Select(user => new { user.Id, user.Name, company = Demo.Companies[user.CompanyId] }));
app.MapPost("/demo/sign-in/{id}", async (string id, HttpContext http) =>
{
    if (Demo.Users.FirstOrDefault(user => user.Id == id) is not { } user)
        return Results.NotFound();
    var identity = new ClaimsIdentity([new(ClaimTypes.NameIdentifier, user.Id), new("company_id", user.CompanyId.ToString())], CookieAuthenticationDefaults.AuthenticationScheme);
    await http.SignInAsync(new ClaimsPrincipal(identity));
    return Results.NoContent();
});

// What the page uses to show, disable or hide each button. Desktop and mobile apps would use IPermissionsClient.
app.MapPermissions("/permissions");

// Each endpoint checks for itself too, so hiding a button is never what keeps someone out.
app.MapGet("/product", async (ShopDbContext db, ICurrentPermissions current) =>
{
    var user = await current.GetAsync();
    var product = await db.Products.SingleAsync(product => product.CompanyId == user.Subject!.CompanyId);
    // Leave out what the user can't see, instead of sending it and relying on the page to hide it.
    return new { product.Name, Price = user.CanRead(ProductPermissions.Price) ? product.Price : (decimal?)null, product.IsApproved };
}).RequireRead(ProductPermissions.Name);

app.MapPut("/product/name", (NameChange change, ShopDbContext db, ICurrentPermissions current) =>
    ChangeProductAsync(db, current, product => product.Name = change.Name)).RequireWrite(ProductPermissions.Name);
app.MapPut("/product/price", (PriceChange change, ShopDbContext db, ICurrentPermissions current) =>
    ChangeProductAsync(db, current, product => product.Price = change.Price)).RequireWrite(ProductPermissions.Price);
app.MapPost("/product/approve", (ShopDbContext db, ICurrentPermissions current) =>
    ChangeProductAsync(db, current, product => product.IsApproved = true)).RequireAllowed(ProductPermissions.Approve);

app.MapPost("/attachments", () => Results.Ok("Attachment saved (not really, this is a sample)")).RequireTask(DocumentPermissions.SaveAttachment);

// Invoices have rules and exceptions of their own, so each is checked as a record.
app.MapGet("/invoices", async (ShopDbContext db, ICurrentPermissions current) =>
{
    var companyId = (await current.GetAsync()).Subject?.CompanyId;
    var invoices = await db.Invoices.Where(invoice => invoice.CompanyId == companyId).OrderBy(invoice => invoice.Id).ToListAsync();
    return invoices.Zip(await current.ForManyAsync(invoices))
        .Where(pair => pair.Second.CanRead(InvoicePermissions.Invoice))
        .Select(pair => new { pair.First.Id, pair.First.Customer, pair.First.Total, pair.First.IsPaid, canEdit = pair.Second.Can(InvoicePermissions.Edit) });
}).RequireAuthorization();

app.MapPut("/invoices/{id:int}", async (int id, TotalChange change, ShopDbContext db, ICurrentPermissions current) =>
{
    if (await db.Invoices.FindAsync(id) is not { } invoice)
        return Results.NotFound();

    var access = await current.ForAsync(invoice);
    if (access.Refusal(InvoicePermissions.Edit) is { } refusal)
        return refusal;

    invoice.Total = change.Total;
    await db.SaveChangesAsync();
    return Results.NoContent();
}).RequireAuthorization();

// Explanations and changes, for administrators, and only within their own company.
var admin = app.MapGroup("/admin").RequireAllowed(AdminPermissions.Manage);

admin.MapGet("/users", async (ICurrentPermissions current) =>
{
    var companyId = (await current.GetAsync()).Subject!.CompanyId;
    return Demo.Users.Where(user => user.CompanyId == companyId).Select(user => new { user.Id, user.Name });
});

admin.MapGet("/tree/{userId}", async (string userId, bool? onlyRefused, int? invoiceId, ShopDbContext db, ICurrentPermissions current, IPermissionManager manager) =>
    await FindAsync(userId, invoiceId, db, current) is not var (companyId, invoice) ? Results.NotFound()
        : Results.Ok(ToView((await manager.ForUserAsync(companyId, userId, invoice)).WithNames(company: Demo.Companies[companyId]).ToTree(onlyRefused: onlyRefused ?? false))));

admin.MapGet("/why/{userId}", async (string userId, string question, int? invoiceId, ShopDbContext db, ICurrentPermissions current, IPermissionManager manager) =>
{
    if (await FindAsync(userId, invoiceId, db, current) is not var (companyId, invoice))
        return Results.NotFound();

    var found = manager.Find(question);
    if (found.Count == 0)
        return Results.Ok(new { answer = "Nothing matches those words.", item = (string?)null, fixes = Array.Empty<string>(), others = Array.Empty<string>() });

    var why = (await manager.WhyAsync(companyId, userId, found[0], invoice)).WithNames(company: Demo.Companies[companyId]);
    return Results.Ok(new
    {
        answer = why.ToString(), item = (string?)found[0].Key, fixes = why.Fixes.Select(fix => fix.Description).ToArray(),
        others = found.Skip(1).Select(item => item.Description ?? item.Key).ToArray(),
    });
});

admin.MapPost("/fix/{userId}", async (string userId, FixChoice choice, ShopDbContext db, ICurrentPermissions current, IPermissionManager manager) =>
{
    if (await FindAsync(userId, choice.InvoiceId, db, current) is not var (companyId, invoice) || manager.Find(choice.Item).FirstOrDefault(item => item.Key == choice.Item) is not { } item)
        return Results.NotFound();

    // Work the fixes out again and never take the changes from the page. If things have changed since, it may no longer be there.
    var why = (await manager.WhyAsync(companyId, userId, item, invoice)).WithNames(company: Demo.Companies[companyId]);
    if (why.Fixes.FirstOrDefault(fix => fix.Description == choice.Fix) is not { } chosen)
        return Results.Conflict();
    await manager.ApplyAsync(chosen);
    return Results.NoContent();
});

admin.MapGet("/roles", async (ICurrentPermissions current, IPermissionManager manager) =>
    await manager.RolesAsync((await current.GetAsync()).Subject!.CompanyId));

admin.MapPut("/roles/{role}/users/{userId}", (string role, string userId, ICurrentPermissions current, IPermissionManager manager) =>
    ChangeMemberAsync(role, userId, current, manager, (companyId, name) => manager.AddToRoleAsync(companyId, userId, name)));
admin.MapDelete("/roles/{role}/users/{userId}", (string role, string userId, ICurrentPermissions current, IPermissionManager manager) =>
    ChangeMemberAsync(role, userId, current, manager, (companyId, name) => manager.RemoveFromRoleAsync(companyId, userId, name)));

// Changes a company's default or, with a role or userId, what that role or user has instead. An empty value resets it.
// Saving a setting for a new role creates the role.
admin.MapPut("/settings", async (SettingChange change, ICurrentPermissions current, IPermissionManager manager, PermissionCatalog catalog) =>
{
    var companyId = (await current.GetAsync()).Subject!.CompanyId;
    if (change.UserId is not null && change.Role is not null)
        return Results.BadRequest();
    if (catalog.Get(change.Permission) is not Permission permission || (change.UserId is not null && !IsIn(companyId, change.UserId)))
        return Results.NotFound();

    try
    {
        var editor = change.UserId is not null ? manager.User(companyId, change.UserId)
            : change.Role is not null ? manager.Role(companyId, change.Role)
            : manager.Company(companyId);
        await editor.SetValue(permission, change.Value).SaveAsync();
        return Results.NoContent();
    }
    catch (ArgumentException)
    {
        return Results.BadRequest();
    }
});

app.Run();

static async Task<IResult> ChangeProductAsync(ShopDbContext db, ICurrentPermissions current, Action<Product> change)
{
    var companyId = (await current.GetAsync()).Subject!.CompanyId;
    change(await db.Products.SingleAsync(product => product.CompanyId == companyId));
    await db.SaveChangesAsync();
    return Results.NoContent();
}

static async Task<IResult> ChangeMemberAsync(string role, string userId, ICurrentPermissions current, IPermissionManager manager, Func<Guid, string, Task> change)
{
    var companyId = (await current.GetAsync()).Subject!.CompanyId;
    if (!IsIn(companyId, userId) || (await manager.RolesAsync(companyId)).FirstOrDefault(existing => existing.Name == role) is not { } found)
        return Results.NotFound();
    await change(companyId, found.Name);
    return Results.NoContent();
}

static bool IsIn(Guid companyId, string userId) => Demo.Users.Any(user => user.Id == userId && user.CompanyId == companyId);

// The administrator's own company, and an invoice in it if one was asked about. Null if the user or invoice isn't theirs.
static async Task<(Guid CompanyId, Invoice? Invoice)?> FindAsync(string userId, int? invoiceId, ShopDbContext db, ICurrentPermissions current)
{
    var companyId = (await current.GetAsync()).Subject!.CompanyId;
    if (!IsIn(companyId, userId))
        return null;
    var invoice = invoiceId is null ? null : await db.Invoices.SingleOrDefaultAsync(invoice => invoice.Id == invoiceId && invoice.CompanyId == companyId);
    return invoiceId is not null && invoice is null ? null : (companyId, invoice);
}

static object ToView(PermissionTreeNode node) => new
{
    node.Name, kind = node.Kind.ToString(), node.Item?.Key, node.Result, node.Summary, node.IsRefused, node.Steps, children = node.Children.Select(ToView),
};

record NameChange(string Name);
record PriceChange(decimal Price);
record TotalChange(decimal Total);
record SettingChange(string? UserId, string? Role, string Permission, string? Value);
record FixChoice(string Item, string Fix, int? InvoiceId);

public partial class Program;
