using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public class RoleTests
{
    private static readonly Access?[] All = [null, Access.None, Access.Read, Access.Write];

    private readonly Fixture _fixture = new();

    private IPermissionManager Manager => _fixture.Manager;

    private static async Task GiveBobRolesAsync(Fixture fixture, params (string Role, Access? Price)[] roles)
    {
        foreach (var (role, price) in roles)
        {
            // Another setting, so that the role exists even when it says nothing about the price.
            await fixture.Manager.Role(Acme, role).Set(ProductPermissions.Name, Access.Read).SetValue(ProductPermissions.Price, price?.ToString()).SaveAsync();
            await fixture.Manager.AddToRoleAsync(Acme, "bob", role);
        }
    }

    [Fact]
    public async Task User_then_role_then_company_then_code_for_every_combination()
    {
        foreach (var company in All)
        foreach (var sales in All)
        foreach (var support in All)
        foreach (var user in All)
        {
            var fixture = new Fixture();
            await fixture.Manager.Company(Acme).SetValue(ProductPermissions.Price, company?.ToString()).SaveAsync();
            await GiveBobRolesAsync(fixture, ("Sales", sales), ("Support", support));
            await fixture.Manager.User(Acme, "bob").SetValue(ProductPermissions.Price, user?.ToString()).SaveAsync();

            var bob = await fixture.Bob();

            var most = sales is null ? support : support is null ? sales : (Access)Math.Max((int)sales, (int)support);
            var expected = user ?? most ?? company ?? Access.None;
            Assert.Equal(expected, bob.AccessTo(ProductPermissions.Price));
            var explanation = bob.Explain(ProductPermissions.Price);
            Assert.Equal(expected.ToString(), Assert.Single(explanation.Steps, step => step.Decided).Value);
            Assert.StartsWith(user is not null ? "user" : most is not null ? "role" : company is not null ? "company" : "code", explanation.DecidedBy);

            // Every suggested fix works here too.
            var why = await fixture.Manager.WhyAsync(Acme, "bob", ProductPermissions.Price);
            Assert.Equal(why.IsAllowed, why.Fixes.Count == 0);
            foreach (var fix in why.Fixes)
            {
                await fixture.Manager.ApplyAsync(fix);
                Assert.True((await fixture.Bob()).CanWrite(ProductPermissions.Price), fix.Description);

                await fixture.Store.SaveAsync([.. fix.Changes.Select(change => change with // put it back
                {
                    Value = (change.Target switch { { Role: "Sales" } => sales, { Role: "Support" } => support, { UserId: not null } => user, _ => company })?.ToString(),
                })]);
            }
        }
    }

    [Fact]
    public async Task The_tree_shows_the_roles()
    {
        var fixture = new Fixture(typeof(ProductPermissions));
        await fixture.Manager.Company(Acme).Set(ProductPermissions.Price, Access.None).SaveAsync();
        await GiveBobRolesAsync(fixture, ("Support", Access.None), ("Sales", Access.Read));

        Assert.Equal("""
            bob @ Acme
            └─ product
               └─ price ..... Read    can see, can't edit
                  ├─ code             None     replaced by company
                  ├─ company          None     replaced by role
                  ├─ role (Sales)     Read   ◄ decided here
                  ├─ role (Support)   None     role (Sales) gives as much or more
                  └─ user             not set
            """.ReplaceLineEndings("\n"), (await fixture.Bob()).WithNames(company: "Acme").ToTree(under: "product.price").ToString());
    }

    [Fact]
    public async Task Why_names_the_role_and_suggests_changing_it()
    {
        await Manager.Role(Acme, "Sales").Set(DocumentPermissions.Attachments, Access.Read).SaveAsync();
        await Manager.AddToRoleAsync(Acme, "bob", "Sales");

        var why = (await Manager.WhyAsync(Acme, "bob", DocumentPermissions.SaveAttachment)).WithNames(company: "Acme");

        Assert.Equal("""
            bob can't "Save an attachment" at Acme. 1 of 2 requirements is not met.

              ✓ document              needs Read    has Read    (code default)
              ✗ document.attachments  needs Write   has Read    (Sales role, bob has no override)

            To allow it, do one of these:
              - Give bob Write on document.attachments                  affects only bob
              - Give the Sales role Write on document.attachments       affects everyone in Sales without an override
            """.ReplaceLineEndings("\n"), why.ToString());
        Assert.Equal("bob can see document.attachments but can't edit it: the Sales role is set to Read, and bob has no override.",
            why.User.Explain(DocumentPermissions.Attachments).Sentence);
    }

    [Fact]
    public async Task Roles_apply_to_the_current_user_and_records_and_belong_to_one_company()
    {
        var invoice = new Invoice { Id = 1, CompanyId = Acme };
        await Manager.Role(Acme, "Sales").Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();
        await Manager.AddToRoleAsync(Acme, "bob", "Sales");

        Assert.Equal(["Sales"], (await _fixture.Permissions.GetAsync()).Roles);
        Assert.True((await _fixture.Permissions.ForAsync(invoice)).CanWrite(InvoicePermissions.Invoice));
        Assert.False((await _fixture.Permissions.ForAsync(new Invoice { Id = 2, CompanyId = Acme, IsPaid = true })).CanWrite(InvoicePermissions.Invoice));

        await Manager.Company(Acme).On(invoice).Set(InvoicePermissions.Invoice, Access.None).SaveAsync(); // a record's exception is more specific
        Assert.False((await _fixture.Permissions.ForAsync(invoice)).CanRead(InvoicePermissions.Invoice));

        Assert.Empty((await Manager.ForUserAsync(Globex, "bob")).Roles);
        Assert.False((await Manager.ForUserAsync(Globex, "bob")).CanRead(InvoicePermissions.Invoice));
        Assert.Equal(["bob"], await Manager.WhoCanAsync(Acme, InvoicePermissions.Edit, ["bob", "sue"]));
    }

    [Fact]
    public async Task A_role_can_be_inspected_on_its_own()
    {
        await Manager.Company(Acme).Set(ProductPermissions.Name, Access.Write).SaveAsync();
        await Manager.Role(Acme, "Sales").Set(ProductPermissions.Price, Access.Write).SaveAsync();

        var sales = await Manager.ForRoleAsync(Acme, "sales");
        Assert.True(sales.CanWrite(ProductPermissions.Name));
        Assert.True(sales.CanWrite(ProductPermissions.Price));
        Assert.False((await Manager.ForCompanyAsync(Acme)).CanRead(ProductPermissions.Price));
    }

    [Fact]
    public async Task Mistakes_are_errors()
    {
        await Manager.Role(Acme, "Sales").Set(ProductPermissions.Price, Access.Write).SaveAsync();

        await Assert.ThrowsAsync<PermissionException>(() => Manager.AddToRoleAsync(Acme, "bob", "Slaes"));
        await Assert.ThrowsAsync<PermissionException>(() => Manager.AddToRoleAsync(Globex, "bob", "Sales"));
        await Assert.ThrowsAsync<PermissionException>(() => Manager.ForRoleAsync(Acme, "Slaes"));
        Assert.Throws<ArgumentException>(() => Manager.Role(Acme, " "));
        Assert.Throws<ArgumentException>(() => Manager.Role(Acme, new string('a', 101)));
        Assert.Throws<PermissionException>(() => Manager.Role(Acme, "Sales").On(new Invoice { Id = 1, CompanyId = Acme }));
        await Manager.RemoveFromRoleAsync(Acme, "bob", "Slaes");
        await Manager.DeleteRoleAsync(Acme, "Slaes");
    }
}
