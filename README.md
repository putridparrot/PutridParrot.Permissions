# PutridParrot.Permissions

Permissions for .NET apps used by many companies. Declare them in C#, set a default per company, change it for a role, a user or a single record, and find out why someone can or can't do something.

Early alpha, for .NET 10 and .NET 11. Not yet published to NuGet.

| Package | What it adds |
|---|---|
| `PutridParrot.Permissions` | Declaring, setting, checking and explaining permissions |
| `PutridParrot.Permissions.EntityFrameworkCore` | Keeps the settings in your own `DbContext` |
| `PutridParrot.Permissions.AspNetCore` | Protects endpoints, and tells clients what their user can do |
| `PutridParrot.Permissions.Client` | The same checks in desktop and mobile apps, offline too |
| `PutridParrot.Permissions.MultiTenant` | Takes the company from PutridParrot.MultiTenant |

## Getting started

Declare each permission next to the feature it is for:

```csharp
public static class ProductPermissions
{
    public static readonly AccessPermission Name = Permission.Access("product.name").Describe("Product name").Default(Access.Read);
    public static readonly AccessPermission Price = Permission.Access("product.price").Describe("Product pricing");
    public static readonly ActionPermission Approve = Permission.Action("product.approve").Describe("Approve products");
}
```

An access permission is `None`, `Read` or `Write`. An action is allowed or denied. Without a default, the answer is `None` or denied.

Register them, and add the tables to your context:

```csharp
builder.Services.AddPermissions(p => p.Define(typeof(ProductPermissions)))
    .AddEntityFrameworkStore<ShopDbContext>()
    .SubjectFromClaims(companyClaim: "company_id");

// in ShopDbContext, then add a migration
protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.ApplyPermissions();
```

Check them. Loading is asynchronous, and the checks after it are not, so they work in UI bindings:

```csharp
UserPermissions user = await current.GetAsync(); // ICurrentPermissions

editPrice.Visible = user.CanRead(ProductPermissions.Price);
editPrice.Enabled = user.CanWrite(ProductPermissions.Price);
approve.Visible = user.Can(ProductPermissions.Approve);
```

Protect the endpoints too. Hiding a button doesn't stop anyone calling what is behind it:

```csharp
app.MapPut("/products/{id}/price", ...).RequireWrite(ProductPermissions.Price); // or RequireRead, RequireAllowed
```

## Changing settings

```csharp
// IPermissionManager
await manager.Company(acme).Set(ProductPermissions.Price, Access.Read).Deny(ProductPermissions.Approve).SaveAsync();

await manager.Role(acme, "Sales").Set(ProductPermissions.Price, Access.Write).SaveAsync(); // creates the role
await manager.AddToRoleAsync(acme, "bob", "Sales");

await manager.User(acme, "sue").Set(ProductPermissions.Price, Access.Write).SaveAsync();
await manager.User(acme, "sue").Reset(ProductPermissions.Price).SaveAsync(); // back to their roles or the company's default
```

Each level has whatever the one before it has, unless you change it there:

```
default in code → company → role → user → one record
```

- The most specific setting wins, and can give more or less than what it replaces. A role or user only needs settings for what is different.
- Roles and overrides belong to one company. A "Sales" role at Acme has nothing to do with one at another company.
- A user can have several roles. Where more than one of them has a setting, the one that gives the most counts. To take something away from one person whatever their roles, use an override.
- Setting a role or user to the same value as the company's default still counts, so it stays if the default changes.
- `RolesAsync` lists a company's roles and who has them. `RemoveFromRoleAsync` and `DeleteRoleAsync` undo the above, and `ForRoleAsync` shows what a role can do. These roles are the library's own, and not those of ASP.NET Core Identity.
- `IPermissionManager` doesn't check who is calling it. Protect your admin pages with a permission of their own, and never take the company's id from the caller.

## Why can't they do that?

People ask about tasks, and a task can need several permissions. Declare it once:

```csharp
public static readonly PermissionTask SaveAttachment = PermissionTask.Define("attachment.save")
    .Describe("Save an attachment")
    .NeedsRead(Document)
    .NeedsWrite(Attachments);
```

Use it for the button with `user.Can(SaveAttachment)`, for the endpoint with `.RequireTask(SaveAttachment)`, and to answer the question:

```csharp
var item = manager.Find("why can't they save an attachment")[0]; // searches keys and descriptions
var why = await manager.WhyAsync(acme, "bob", item);
Console.WriteLine(why.WithNames(company: "Acme"));
```

```
bob can't "Save an attachment" at Acme. 1 of 2 requirements is not met.

  ✓ document              needs Read    has Read    (code default)
  ✗ document.attachments  needs Write   has Read    (company default, bob has no override)

To allow it, do one of these:
  - Give bob Write on document.attachments       affects only bob
  - Set Acme's default to Write                  affects everyone at Acme without a role setting or override
```

Each fix has been checked to work, and `manager.ApplyAsync(why.Fixes[0])` makes the change. If permissions aren't the cause, the answer says so.

To see everything a user can do, print `user.ToTree()`, or walk its `Children` to fill a tree view:

```
bob @ Acme
└─ product
   ├─ price ....... Read    can see, can't edit
   │  ├─ code      None     replaced by company
   │  ├─ company   Read   ◄ decided here
   │  └─ user      not set
   └─ approve ..... Deny    not allowed
      ├─ code      Deny     replaced by company
      ├─ company   Allow    replaced by user
      └─ user      Deny   ◄ decided here
```

`ToTree(under: "product")` shows one branch and `ToTree(onlyRefused: true)` leaves out what they have in full. `user.ToString()` gives a table, and `user.Explain(permission)` a sentence. The groups are only for display: a setting on `product` has no effect on `product.price`.

Refused requests are logged with the reason, under `PutridParrot.Permissions.Refused`. These explanations describe how your app is set up, so show them to administrators only.

## One particular record

Describe the type of record once:

```csharp
p.Record<Invoice>("invoice", id: i => i.Id, company: i => i.CompanyId)
```

Then an administrator can make an exception for one, and code can have rules:

```csharp
await manager.User(acme, "bob").On(invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();

public static readonly AccessPermission Invoice = Permission.Access("invoice").Describe("Invoices")
    .LimitWhen<Invoice>(i => i.IsPaid, Access.Read, "Paid invoices can't be edited")
    .LimitWhen<Invoice>((i, who) => i.CreatedBy == who.UserId, Access.Read, "You can't edit an invoice you created");
```

Rules only ever reduce access, and no setting gets past one. Actions have `DenyWhen`.

**Check the record itself.** `GetAsync` and `RequireWrite` give the general answer, which can't include its rules and exceptions:

```csharp
app.MapPut("/invoices/{id}", async (int id, ShopDbContext db, ICurrentPermissions current) =>
{
    var invoice = await db.Invoices.FindAsync(id);
    if (invoice is null)
        return Results.NotFound();

    var access = await current.ForAsync(invoice);
    if (access.Refusal(InvoicePermissions.Invoice) is { } refusal)
        return refusal; // a 403, with the reason logged
    ...
}).RequireAuthorization();
```

- For a list, `ForManyAsync` loads all the exceptions together.
- Rules are C#, not SQL. If a paged list must leave records out, filter them in your query too.
- `WhyAsync` takes the record as well.
- When you delete a record, call `manager.ForgetRecordAsync(record)` to remove its exceptions.

## Desktop and mobile

Put the permission classes in a library that the server and the apps share. On the server:

```csharp
app.MapPermissions("/permissions"); // the caller's own results, without the reasons
```

In the app:

```csharp
services.AddPermissionsClient(
    p => p.Define(typeof(ProductPermissions)),
    http: provider => provider.GetRequiredService<IHttpClientFactory>().CreateClient("api"), // with a base address and the user's sign-in
    configure: o => o.CacheFolder = FileSystem.AppDataDirectory); // MAUI; leave out to keep no offline copy

await permissions.LoadAsync(companyId, userId); // IPermissionsClient: after sign-in, and to catch up with changes
await permissions.ClearAsync();                 // at sign-out
```

A view model for WPF or MAUI:

```csharp
public class ProductViewModel : ObservableObject
{
    private readonly IPermissionsClient _permissions;

    public ProductViewModel(IPermissionsClient permissions)
    {
        _permissions = permissions;
        permissions.Changed += (_, _) => OnPropertyChanged(string.Empty); // everything
    }

    public bool CanSeePrice => _permissions.Current.CanRead(ProductPermissions.Price);
    public bool CanEditPrice => _permissions.Current.CanWrite(ProductPermissions.Price);
}
```

```xml
<Button Content="Edit price" IsEnabled="{Binding CanEditPrice}" />              <!-- WPF -->
<Button Text="Edit price" IsEnabled="{Binding CanEditPrice}" IsVisible="{Binding CanSeePrice}" /> <!-- MAUI -->
```

To test it, mock `IPermissionsClient` and make the permissions for it to return. This example uses Moq:

```csharp
var catalog = PermissionCatalog.Create(p => p.Define(typeof(ProductPermissions)));
var client = new Mock<IPermissionsClient>();
client.Setup(c => c.Current).Returns(UserPermissions.Create(catalog, new(companyId, "bob"), p => p.Set(ProductPermissions.Price, Access.Write)));

Assert.True(new ProductViewModel(client.Object).CanEditPrice);
```

On the server, do the same with `ICurrentPermissions`.

- If the server can't be reached, the last copy for the same user and company is used for up to 7 days (`MaxOfflineAge`).
- For a record, have the server send `access.ToResult()` along with it, and pass that to `permissions.Read(result)`.
- The app only decides what to show. The server must check every request.

## Good to know

- **Anything uncertain is refused.** With nobody signed in, or no company, even defaults in code don't apply. A stored value that can't be read gives nothing. A rule that throws refuses access. A record from another company is always refused.
- Using a permission that isn't registered throws.
- Permissions are read once per request and not kept between requests, so a change applies from the next one. In Blazor Server, where a scope lasts as long as the page, call `ICurrentPermissions.Refresh()` to catch up.
- Renaming a key leaves its stored settings behind. They are ignored, with a warning in the log.
- Company ids are `Guid`s. User ids are strings of up to 128 characters, and role names up to 100.
- Settings are kept in memory until you add a store. `UseStore<T>` and `UseSubject<T>` take your own.
- With PutridParrot.MultiTenant, use `.CompanyFromTenant()` in place of `SubjectFromClaims`, and put `UseMultiTenant` before `UseAuthorization`.

## Sample

[samples/Shop](samples/Shop) has two companies and five users to switch between, with an admin page that answers "why can't they?", applies fixes and shows the tree.

```
dotnet run --project samples/Shop
```

Then open http://localhost:5080. Its database is recreated each time it starts.

## Building

`dotnet test` needs the .NET 10 and 11 runtimes. Until PutridParrot.MultiTenant is on NuGet, its repository must be in a folder next to this one.
