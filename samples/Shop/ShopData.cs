using Microsoft.EntityFrameworkCore;
using PutridParrot.Permissions;
using PutridParrot.Permissions.EntityFrameworkCore;

namespace Shop;

public class Product
{
    public int Id { get; set; }
    public Guid CompanyId { get; set; }
    public required string Name { get; set; }
    public decimal Price { get; set; }
    public bool IsApproved { get; set; }
}

public class Invoice
{
    public int Id { get; set; }
    public Guid CompanyId { get; set; }
    public required string Customer { get; set; }
    public decimal Total { get; set; }
    public bool IsPaid { get; set; }
}

public class ShopDbContext(DbContextOptions<ShopDbContext> options) : DbContext(options)
{
    public DbSet<Product> Products => Set<Product>();
    public DbSet<Invoice> Invoices => Set<Invoice>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.ApplyPermissions();
}

public sealed record DemoUser(string Id, string Name, Guid CompanyId);

public static class Demo
{
    public static readonly Guid Acme = new("aaaaaaaa-0000-0000-0000-000000000001");
    public static readonly Guid Globex = new("bbbbbbbb-0000-0000-0000-000000000002");
    public static readonly Dictionary<Guid, string> Companies = new() { [Acme] = "Acme", [Globex] = "Globex" };

    public static readonly DemoUser[] Users =
    [
        new("alice", "Alice (administrator)", Acme), new("bob", "Bob", Acme), new("sue", "Sue", Acme),
        new("gina", "Gina (administrator)", Globex), new("greg", "Greg", Globex),
    ];

    /// <summary>Starts again with a new database each time the sample runs.</summary>
    public static async Task ResetAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ShopDbContext>();
        await db.Database.EnsureDeletedAsync();
        await db.Database.EnsureCreatedAsync();

        var blocked = new Invoice { Id = 1042, CompanyId = Acme, Customer = "Hooli", Total = 950 };
        db.AddRange(
            new Product { Id = 1, CompanyId = Acme, Name = "Anvil", Price = 99 },
            new Product { Id = 2, CompanyId = Globex, Name = "Laser", Price = 4999 },
            new Invoice { Id = 1041, CompanyId = Acme, Customer = "Initech", Total = 120, IsPaid = true },
            blocked,
            new Invoice { Id = 1043, CompanyId = Acme, Customer = "Umbrella", Total = 400 },
            new Invoice { Id = 2001, CompanyId = Globex, Customer = "Soylent", Total = 75 });
        await db.SaveChangesAsync();

        var permissions = scope.ServiceProvider.GetRequiredService<IPermissionManager>();
        await permissions.Company(Acme)
            .Set(ProductPermissions.Price, Access.Read)
            .Set(DocumentPermissions.Attachments, Access.Read)
            .Set(InvoicePermissions.Invoice, Access.Write)
            .SaveAsync();
        await permissions.Role(Acme, "Administrators").Allow(AdminPermissions.Manage).SaveAsync();
        await permissions.Role(Acme, "Sales").Set(ProductPermissions.Price, Access.Write).SaveAsync();
        await permissions.AddToRoleAsync(Acme, "alice", "Administrators");
        await permissions.AddToRoleAsync(Acme, "sue", "Sales");
        await permissions.User(Acme, "sue").Allow(ProductPermissions.Approve).SaveAsync(); // only Sue, not everyone in Sales
        await permissions.User(Acme, "bob").On(blocked).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();

        await permissions.Company(Globex).Set(ProductPermissions.Name, Access.Write).SaveAsync();
        await permissions.Role(Globex, "Administrators").Allow(AdminPermissions.Manage).SaveAsync();
        await permissions.AddToRoleAsync(Globex, "gina", "Administrators");
    }
}
