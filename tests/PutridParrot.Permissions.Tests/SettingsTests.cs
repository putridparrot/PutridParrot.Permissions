using Microsoft.Extensions.DependencyInjection;
using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public class SettingsTests
{
    private readonly Fixture _fixture = new();

    public static TheoryData<Access, Access?, Access?> EveryCombination()
    {
        Access?[] all = [null, Access.None, Access.Read, Access.Write];
        var data = new TheoryData<Access, Access?, Access?>();
        foreach (var code in Enum.GetValues<Access>())
            foreach (var company in all)
                foreach (var user in all)
                    data.Add(code, company, user);
        return data;
    }

    [Theory, MemberData(nameof(EveryCombination))]
    public async Task User_then_company_then_code(Access code, Access? company, Access? user)
    {
        var permission = Permission.Access("thing").Default(code);
        var services = new ServiceCollection();
        services.AddPermissions(p => p.Add(permission));
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var manager = scope.ServiceProvider.GetRequiredService<IPermissionManager>();
        if (company is { } c)
            await manager.Company(Acme).Set(permission, c).SaveAsync();
        if (user is { } u)
            await manager.User(Acme, "bob").Set(permission, u).SaveAsync();

        var bob = await manager.ForUserAsync(Acme, "bob");

        var expected = user ?? company ?? code;
        Assert.Equal(expected, bob.AccessTo(permission));
        Assert.Equal(expected >= Access.Read, bob.CanRead(permission));
        Assert.Equal(expected == Access.Write, bob.CanWrite(permission));
        var explanation = bob.Explain(permission);
        Assert.Equal(user is not null ? "user" : company is not null ? "company" : "code", explanation.DecidedBy);
        Assert.Equal(expected.ToString(), Assert.Single(explanation.Steps, step => step.Decided).Value);
    }

    [Theory]
    [InlineData(null, null, false)]
    [InlineData(true, null, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, true)]
    public async Task Actions_follow_the_same_order(bool? company, bool? user, bool expected)
    {
        var manager = _fixture.Manager;
        if (company is { } c)
            await (c ? manager.Company(Acme).Allow(ProductPermissions.Approve) : manager.Company(Acme).Deny(ProductPermissions.Approve)).SaveAsync();
        if (user is { } u)
            await (u ? manager.User(Acme, "bob").Allow(ProductPermissions.Approve) : manager.User(Acme, "bob").Deny(ProductPermissions.Approve)).SaveAsync();

        Assert.Equal(expected, (await _fixture.Bob()).Can(ProductPermissions.Approve));
    }

    [Fact]
    public async Task An_override_the_same_as_the_default_stays_until_it_is_reset()
    {
        var manager = _fixture.Manager;
        await manager.Company(Acme).Set(ProductPermissions.Price, Access.Read).SaveAsync();
        await manager.User(Acme, "bob").Set(ProductPermissions.Price, Access.Read).SaveAsync();
        await manager.Company(Acme).Set(ProductPermissions.Price, Access.Write).SaveAsync();
        Assert.Equal(Access.Read, (await _fixture.Bob()).AccessTo(ProductPermissions.Price));

        await manager.User(Acme, "bob").Reset(ProductPermissions.Price).SaveAsync();
        Assert.Equal(Access.Write, (await _fixture.Bob()).AccessTo(ProductPermissions.Price));
    }

    [Fact]
    public async Task Companies_and_users_are_kept_apart()
    {
        var manager = _fixture.Manager;
        await manager.Company(Acme).Set(ProductPermissions.Price, Access.Read).SaveAsync();
        await manager.User(Acme, "bob").Set(ProductPermissions.Price, Access.Write).SaveAsync();

        Assert.Equal(Access.None, (await manager.ForUserAsync(Globex, "bob")).AccessTo(ProductPermissions.Price));
        Assert.Equal(Access.Read, (await manager.ForUserAsync(Acme, "sue")).AccessTo(ProductPermissions.Price));
        Assert.Equal(Access.Read, (await manager.ForCompanyAsync(Acme)).AccessTo(ProductPermissions.Price));
    }

    [Fact]
    public async Task Nothing_changes_until_it_is_saved()
    {
        _fixture.Manager.User(Acme, "bob").Set(ProductPermissions.Price, Access.Write);
        Assert.False((await _fixture.Bob()).CanRead(ProductPermissions.Price));
    }

    [Fact]
    public async Task With_nobody_signed_in_everything_is_refused_even_code_defaults()
    {
        foreach (var subject in new[] { null, new PermissionSubject(Guid.Empty, "bob"), new PermissionSubject(Acme, "") })
        {
            _fixture.Current = subject;
            var nobody = await _fixture.Permissions.GetAsync();
            Assert.False(nobody.CanRead(ProductPermissions.Name));
            Assert.False(nobody.Can(DocumentPermissions.SaveAttachment));
            Assert.Contains("nobody is signed in", nobody.Explain(ProductPermissions.Name).Sentence);
            Assert.False((await _fixture.Permissions.ForAsync(new Invoice { Id = 1, CompanyId = Acme })).CanRead(InvoicePermissions.Invoice));
        }
    }

    [Fact]
    public async Task An_unregistered_permission_throws()
    {
        var bob = await _fixture.Bob();
        Assert.Throws<PermissionException>(() => bob.CanRead(Permission.Access("product.prise")));
        Assert.Throws<PermissionException>(() => bob.Can(Permission.Action("product.price"))); // the wrong kind
        Assert.Throws<PermissionException>(() => _fixture.Manager.Company(Acme).Set(Permission.Access("product.prise"), Access.Read));
    }

    [Fact]
    public async Task A_value_that_cant_be_read_gives_nothing_and_is_logged_once()
    {
        await _fixture.Manager.Company(Acme).Set(ProductPermissions.Name, Access.Write).SaveAsync();
        await _fixture.Store.SaveAsync([new(new(Acme, "bob"), "product.name", "Wrte")]);

        await _fixture.Bob();
        var bob = await _fixture.Bob();

        Assert.Equal(Access.None, bob.AccessTo(ProductPermissions.Name));
        Assert.Contains("stored value 'Wrte' can't be read", bob.Explain(ProductPermissions.Name).Sentence);
        Assert.Contains("◄ decided here: stored value 'Wrte' can't be read", bob.ToTree().ToString());
        Assert.Single(_fixture.Log, line => line.Contains("'Wrte'"));
    }

    [Fact]
    public async Task A_stored_key_that_is_no_longer_declared_is_ignored_and_logged_once()
    {
        await _fixture.Store.SaveAsync([new(new(Acme), "product.colour", "Write")]);
        await _fixture.Bob();
        await _fixture.Bob();
        Assert.Single(_fixture.Log, line => line.Contains("'product.colour'"));
    }

    [Fact]
    public async Task Permissions_load_once_per_scope_until_refreshed_or_the_user_changes()
    {
        await _fixture.Permissions.GetAsync();
        await _fixture.Permissions.GetAsync();
        Assert.Equal(1, _fixture.Store.Loads);

        _fixture.Permissions.Refresh();
        await _fixture.Permissions.GetAsync();
        Assert.Equal(2, _fixture.Store.Loads);

        _fixture.Current = new(Acme, "sue");
        Assert.Equal("sue", (await _fixture.Permissions.GetAsync()).Subject!.UserId);
    }

    [Fact]
    public void Mistakes_in_declarations_throw_at_startup()
    {
        Assert.Throws<PermissionException>(() => Add(p => p.Add(Permission.Access("a"), Permission.Action("A"))));
        Assert.Throws<PermissionException>(() => Add(p => p.Add(PermissionTask.Define("t"))));
        Assert.Throws<PermissionException>(() => Add(p => p.Add(PermissionTask.Define("t").NeedsRead(Permission.Access("missing")))));
        Assert.Throws<PermissionException>(() => Add(p => p.Define(typeof(Invoice))));
        Assert.Throws<PermissionException>(() => Add(p => p.Define(typeof(InvoicePermissions)))); // has rules, but no Record<Invoice>
        Assert.Throws<ArgumentException>(() => Permission.Access(""));
        Assert.Throws<ArgumentException>(() => Permission.Access("a..b"));
        Assert.Throws<ArgumentException>(() => Permission.Access("a").LimitWhen<Invoice>(_ => true, Access.Write, "Pointless"));

        static void Add(Action<PermissionCatalogBuilder> define) => new ServiceCollection().AddPermissions(define);
    }

    [Fact]
    public void Each_part_of_an_app_can_add_its_own()
    {
        var services = new ServiceCollection();
        services.AddPermissions(p => p.Define(typeof(ProductPermissions)));
        services.AddPermissions(p => p.Define(typeof(DocumentPermissions)).Define(typeof(ProductPermissions)));
        using var provider = services.BuildServiceProvider();
        Assert.Equal(5, provider.GetRequiredService<PermissionCatalog>().Permissions.Count);
    }

    [Fact]
    public async Task Values_from_an_admin_page_are_checked()
    {
        var editor = _fixture.Manager.User(Acme, "bob");
        Assert.Throws<ArgumentException>(() => editor.SetValue(ProductPermissions.Price, "Allow"));
        await editor.SetValue(ProductPermissions.Price, "Write").SaveAsync();
        Assert.True((await _fixture.Bob()).CanWrite(ProductPermissions.Price));
        await editor.SetValue(ProductPermissions.Price, "").SaveAsync();
        Assert.False((await _fixture.Bob()).CanRead(ProductPermissions.Price));
    }
}
