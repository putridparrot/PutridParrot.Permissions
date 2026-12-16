using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using PutridParrot.Permissions.EntityFrameworkCore;
using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public sealed class EntityFrameworkTests : IDisposable
{
    // A named in-memory database, which lasts for as long as this connection is open.
    private readonly SqliteConnection _connection = new($"Data Source={Guid.NewGuid():N};Mode=Memory;Cache=Shared");
    private readonly FailingInterceptor _failing = new();
    private readonly ServiceProvider _services;
    private readonly Invoice _invoice = new() { Id = 1042, CompanyId = Acme };

    public EntityFrameworkTests()
    {
        _connection.Open();
        var services = new ServiceCollection();
        services.AddDbContext<ShopDbContext>(o => o.UseSqlite(_connection.ConnectionString).AddInterceptors(_failing));
        services.AddDbContext<PlainDbContext>(o => o.UseSqlite(_connection.ConnectionString));
        services.AddPermissions(p => p
                .Define(typeof(ProductPermissions)).Define(typeof(InvoicePermissions))
                .Record<Invoice>("invoice", i => i.Id, i => i.CompanyId))
            .AddEntityFrameworkStore<ShopDbContext>();
        _services = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
        using var scope = _services.CreateScope();
        scope.ServiceProvider.GetRequiredService<ShopDbContext>().Database.EnsureCreated();
    }

    public void Dispose()
    {
        _services.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task Settings_at_every_level_are_saved_changed_and_removed()
    {
        await InScopeAsync(async manager =>
        {
            await manager.Company(Acme).Set(InvoicePermissions.Invoice, Access.Read).Allow(ProductPermissions.Approve).SaveAsync();
            await manager.User(Acme, "bob").Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();
            await manager.Company(Acme).On(_invoice).Set(InvoicePermissions.Invoice, Access.None).SaveAsync();
            await manager.User(Acme, "bob").On(_invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();
        });

        await InScopeAsync(async manager =>
        {
            Assert.Equal(["Read", "Write", "None", "Read"],
                (await manager.ForUserAsync(Acme, "bob", _invoice)).Explain(InvoicePermissions.Invoice).Steps.Skip(1).Select(step => step.Value));
            Assert.Equal(Access.None, (await manager.ForUserAsync(Acme, "sue", _invoice)).AccessTo(InvoicePermissions.Invoice));
            Assert.Equal(Access.None, (await manager.ForUserAsync(Globex, "bob")).AccessTo(InvoicePermissions.Invoice));
            Assert.True((await manager.ForCompanyAsync(Acme)).Can(ProductPermissions.Approve));

            await manager.User(Acme, "bob").Set(InvoicePermissions.Invoice, Access.None).SaveAsync();
            Assert.Equal(Access.None, (await manager.ForUserAsync(Acme, "bob")).AccessTo(InvoicePermissions.Invoice));
            await manager.User(Acme, "bob").Reset(InvoicePermissions.Invoice).SaveAsync();
            Assert.Equal(Access.Read, (await manager.ForUserAsync(Acme, "bob")).AccessTo(InvoicePermissions.Invoice));

            await manager.ForgetRecordAsync(_invoice);
            Assert.Equal(Access.Read, (await manager.ForUserAsync(Acme, "sue", _invoice)).AccessTo(InvoicePermissions.Invoice));
        });
    }

    [Fact]
    public async Task Roles_are_saved_changed_and_removed()
    {
        await InScopeAsync(async manager =>
        {
            await manager.Company(Acme).Set(ProductPermissions.Price, Access.Read).SaveAsync();
            await manager.Role(Acme, "Sales").Set(ProductPermissions.Price, Access.Write).SaveAsync();
            await manager.AddToRoleAsync(Acme, "bob", "sales");
            await manager.AddToRoleAsync(Acme, "bob", "Sales"); // again changes nothing
        });

        await InScopeAsync(async manager =>
        {
            Assert.Equal(Access.Write, (await manager.ForUserAsync(Acme, "bob")).AccessTo(ProductPermissions.Price));
            Assert.Equal(Access.Read, (await manager.ForUserAsync(Acme, "sue")).AccessTo(ProductPermissions.Price));
            var role = Assert.Single(await manager.RolesAsync(Acme));
            Assert.Equal("Sales", role.Name);
            Assert.Equal(["bob"], role.UserIds);
            Assert.Empty(await manager.RolesAsync(Globex));

            await manager.Role(Acme, "SALES").Set(ProductPermissions.Price, Access.None).SaveAsync();
            Assert.Single(await manager.RolesAsync(Acme)); // the same role
            Assert.Equal(Access.None, (await manager.ForUserAsync(Acme, "bob")).AccessTo(ProductPermissions.Price));
            await manager.RemoveFromRoleAsync(Acme, "bob", "Sales");
            Assert.Equal(Access.Read, (await manager.ForUserAsync(Acme, "bob")).AccessTo(ProductPermissions.Price));

            await manager.AddToRoleAsync(Acme, "bob", "Sales");
            await manager.DeleteRoleAsync(Acme, "Sales");
            Assert.Empty(await manager.RolesAsync(Acme));
            Assert.Empty((await manager.ForUserAsync(Acme, "bob")).Roles);
        });
    }

    [Fact]
    public async Task A_save_that_fails_changes_nothing()
    {
        _failing.FailOn = "UserPermissions";
        await InScopeAsync(async manager =>
        {
            var why = new PermissionFix("", "", [
                new(new(Acme), "product.price", "Write"),
                new(new(Acme, "bob"), "product.price", "Write")]);
            var error = await Assert.ThrowsAnyAsync<Exception>(() => manager.ApplyAsync(why));
            Assert.Contains("The disk is full", error.ToString());
            _failing.FailOn = null;
            Assert.Equal(Access.None, (await manager.ForCompanyAsync(Acme)).AccessTo(ProductPermissions.Price));
        });
    }

    [Fact]
    public async Task The_apps_own_pending_changes_are_left_alone()
    {
        await using var scope = _services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ShopDbContext>();
        db.Products.Add(new Product { Name = "Half finished" });

        await scope.ServiceProvider.GetRequiredService<IPermissionManager>().Company(Acme).Set(ProductPermissions.Price, Access.Read).SaveAsync();

        Assert.Equal(EntityState.Added, Assert.Single(db.ChangeTracker.Entries()).State);
        Assert.Equal(0, await db.Products.CountAsync());
    }

    [Fact]
    public async Task Someone_else_saving_the_same_setting_first_is_not_an_error()
    {
        // Adds the same row between this save reading it and writing it.
        _failing.BeforeSave = () =>
        {
            using var command = _connection.CreateCommand();
            command.CommandText = "INSERT INTO CompanyPermissions (CompanyId, Permission, Value) VALUES ($company, 'product.price', 'None')";
            command.Parameters.AddWithValue("$company", Acme);
            command.ExecuteNonQuery();
        };

        await InScopeAsync(async manager =>
        {
            await manager.Company(Acme).Set(ProductPermissions.Price, Access.Write).SaveAsync();
            Assert.Null(_failing.BeforeSave); // it did run
            Assert.Equal(Access.Write, (await manager.ForCompanyAsync(Acme)).AccessTo(ProductPermissions.Price));
        });
    }

    [Fact]
    public async Task Forgetting_to_add_the_tables_is_explained()
    {
        var services = new ServiceCollection();
        services.AddDbContext<PlainDbContext>(o => o.UseSqlite(_connection.ConnectionString));
        services.AddPermissions(p => p.Define(typeof(ProductPermissions))).AddEntityFrameworkStore<PlainDbContext>();
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        var error = await Assert.ThrowsAsync<PermissionException>(() => scope.ServiceProvider.GetRequiredService<IPermissionManager>().ForUserAsync(Acme, "bob"));
        Assert.Contains("ApplyPermissions", error.Message);
    }

    private async Task InScopeAsync(Func<IPermissionManager, Task> work)
    {
        await using var scope = _services.CreateAsyncScope();
        await work(scope.ServiceProvider.GetRequiredService<IPermissionManager>());
    }

    private sealed class FailingInterceptor : DbCommandInterceptor, ISaveChangesInterceptor
    {
        public string? FailOn { get; set; }
        public Action? BeforeSave { get; set; }

        public ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var before = BeforeSave;
            BeforeSave = null;
            before?.Invoke();
            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult<System.Data.Common.DbDataReader>> ReaderExecutingAsync(System.Data.Common.DbCommand command, CommandEventData eventData,
            InterceptionResult<System.Data.Common.DbDataReader> result, CancellationToken cancellationToken = default)
        {
            if (FailOn is not null && command.CommandText.Contains($"INSERT INTO \"{FailOn}\""))
            {
                // The company's row has to have been written by now, or this wouldn't show that it is undone.
                Assert.Contains("CompanyPermissions", command.CommandText + string.Concat(Seen));
                throw new InvalidOperationException("The disk is full");
            }

            Seen.Add(command.CommandText);
            return ValueTask.FromResult(result);
        }

        private List<string> Seen { get; } = [];
    }
}

public class Product
{
    public int Id { get; set; }
    public required string Name { get; set; }
}

public class ShopDbContext(DbContextOptions<ShopDbContext> options) : DbContext(options)
{
    public DbSet<Product> Products => Set<Product>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.ApplyPermissions();
}

public class PlainDbContext(DbContextOptions<PlainDbContext> options) : DbContext(options);
