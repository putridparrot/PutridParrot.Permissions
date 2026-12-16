using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public class ExplanationTests
{
    private readonly Fixture _fixture = new(typeof(ProductPermissions));

    private async Task SetUpProductsAsync()
    {
        await _fixture.Manager.Company(Acme).Set(ProductPermissions.Price, Access.Read).Allow(ProductPermissions.Approve).SaveAsync();
        await _fixture.Manager.User(Acme, "bob").Deny(ProductPermissions.Approve).SaveAsync();
    }

    private static void AssertText(string expected, string actual) => Assert.Equal(expected.ReplaceLineEndings("\n"), actual);

    [Fact]
    public async Task Table()
    {
        await _fixture.Manager.Company(Acme).Set(ProductPermissions.Price, Access.Read).Deny(ProductPermissions.Approve).SaveAsync();
        await _fixture.Manager.User(Acme, "sue").Set(ProductPermissions.Price, Access.Write).Allow(ProductPermissions.Approve).SaveAsync();

        AssertText("""
            Permission        Result  From     Code   Company  User
            product.name      Read    code     Read   -        -
            product.price     Write   user     None   Read     Write
            product.approve   Allow   user     Deny   Deny     Allow
            """, (await _fixture.Manager.ForUserAsync(Acme, "sue")).ToString());
    }

    [Fact]
    public async Task Tree()
    {
        await SetUpProductsAsync();

        AssertText("""
            bob @ Acme
            └─ product
               ├─ name ........ Read    can see, can't edit
               │  ├─ code      Read   ◄ decided here
               │  ├─ company   not set
               │  └─ user      not set
               ├─ price ....... Read    can see, can't edit
               │  ├─ code      None     replaced by company
               │  ├─ company   Read   ◄ decided here
               │  └─ user      not set
               └─ approve ..... Deny    not allowed
                  ├─ code      Deny     replaced by company
                  ├─ company   Allow    replaced by user
                  └─ user      Deny   ◄ decided here
            """, (await _fixture.Bob()).WithNames(company: "Acme").ToTree().ToString());
    }

    [Fact]
    public async Task Tree_with_a_key_that_is_also_a_group_and_tasks()
    {
        var fixture = new Fixture(typeof(DocumentPermissions));

        AssertText("""
            bob @ Acme
            ├─ document ..... Read    can see, can't edit
            │  ├─ code      Read   ◄ decided here
            │  ├─ company   not set
            │  ├─ user      not set
            │  └─ attachments ..... None    can't see
            │     ├─ code      None   ◄ decided here
            │     ├─ company   not set
            │     └─ user      not set
            └─ Tasks
               └─ attachment.save ..... Deny    Save an attachment
                  ├─ document ................. Read    needs Read
                  └─ document.attachments ..... None    needs Write, not met
            """, (await fixture.Bob()).WithNames(company: "Acme").ToTree().ToString());
    }

    [Fact]
    public async Task Tree_filters()
    {
        var fixture = new Fixture();
        await fixture.Manager.User(Acme, "bob").Set(ProductPermissions.Price, Access.Write).SaveAsync();
        var bob = await fixture.Bob();

        Assert.Equal(["product"], bob.ToTree(under: "product").Children.Select(node => node.Name));
        Assert.Equal(["name", "price", "approve"], bob.ToTree(under: "product").Children[0].Children.Select(node => node.Name));
        Assert.Equal(["name", "approve"], bob.ToTree(under: "product", onlyRefused: true).Children[0].Children.Select(node => node.Name));
        Assert.Empty(bob.ToTree(under: "prod").Children);
    }

    [Fact]
    public async Task Sentences()
    {
        await SetUpProductsAsync();
        var bob = (await _fixture.Bob()).WithNames(company: "Acme");

        Assert.Equal("bob can see product.price but can't edit it: the company default is Read, and bob has no override.", bob.Explain(ProductPermissions.Price).ToString());
        Assert.Equal("bob can see product.name but can't edit it: the default in code is Read, and neither Acme nor bob has a setting.", bob.Explain(ProductPermissions.Name).ToString());
        Assert.Equal("bob isn't allowed product.approve: bob has an override of Deny.", bob.Explain(ProductPermissions.Approve).ToString());
    }

    [Fact]
    public async Task Why_cant_bob_save_an_attachment()
    {
        var fixture = new Fixture();
        await fixture.Manager.Company(Acme).Set(DocumentPermissions.Attachments, Access.Read).SaveAsync();

        var task = Assert.Single(fixture.Manager.Find("why can user not save a attachment"));
        var why = await fixture.Manager.WhyAsync(Acme, "bob", task);

        Assert.False(why.IsAllowed);
        AssertText("""
            bob can't "Save an attachment" at Acme. 1 of 2 requirements is not met.

              ✓ document              needs Read    has Read    (code default)
              ✗ document.attachments  needs Write   has Read    (company default, bob has no override)

            To allow it, do one of these:
              - Give bob Write on document.attachments       affects only bob
              - Set Acme's default to Write                  affects everyone at Acme without a role setting or override
            """, why.WithNames(company: "Acme").ToString());
    }

    [Fact]
    public async Task Why_with_several_things_missing_and_an_override_in_the_way()
    {
        var fixture = new Fixture();
        await fixture.Manager.Company(Acme).Set(DocumentPermissions.Attachments, Access.Write).SaveAsync();
        await fixture.Manager.User(Acme, "bob").Set(DocumentPermissions.Document, Access.None).Set(DocumentPermissions.Attachments, Access.None).SaveAsync();

        var why = (await fixture.Manager.WhyAsync(Acme, "bob", DocumentPermissions.SaveAttachment)).WithNames(company: "Acme");

        Assert.Contains("2 of 2 requirements are not met.", why.ToString());
        Assert.Equal(
        [
            "Remove bob's override from document, and Remove bob's override from document.attachments",
            "Give bob Read on document and Write on document.attachments",
        ], why.Fixes.Select(fix => fix.Description));
    }

    [Fact]
    public async Task Every_suggested_fix_works_for_every_setup()
    {
        Access?[] all = [null, Access.None, Access.Read, Access.Write];
        var invoice = new Invoice { Id = 1042, CompanyId = Acme };
        var applied = 0;
        foreach (var company in all)
        foreach (var user in all)
        foreach (var everyone in all)
        foreach (var bob in all)
        {
            // A fix is applied from scratch, so each gets a fixture of its own.
            for (var i = 0; ; i++)
            {
                var fixture = new Fixture();
                var manager = fixture.Manager;
                await manager.Company(Acme).SetValue(InvoicePermissions.Invoice, company?.ToString()).SaveAsync();
                await manager.User(Acme, "bob").SetValue(InvoicePermissions.Invoice, user?.ToString()).SaveAsync();
                await manager.Company(Acme).On(invoice).SetValue(InvoicePermissions.Invoice, everyone?.ToString()).SaveAsync();
                await manager.User(Acme, "bob").On(invoice).SetValue(InvoicePermissions.Invoice, bob?.ToString()).SaveAsync();

                var why = await manager.WhyAsync(Acme, "bob", InvoicePermissions.Edit, invoice);
                Assert.Equal(why.IsAllowed, why.Fixes.Count == 0);
                if (i >= why.Fixes.Count)
                    break;
                await manager.ApplyAsync(why.Fixes[i]);
                Assert.True((await manager.WhyAsync(Acme, "bob", InvoicePermissions.Edit, invoice)).IsAllowed, why.Fixes[i].Description);
                applied++;
            }
        }

        Assert.True(applied > 200);
    }

    [Fact]
    public async Task Why_when_permissions_are_not_the_cause()
    {
        var fixture = new Fixture();
        await fixture.Manager.User(Acme, "bob").Set(DocumentPermissions.Attachments, Access.Write).SaveAsync();

        var why = await fixture.Manager.WhyAsync(Acme, "bob", DocumentPermissions.SaveAttachment);

        Assert.True(why.IsAllowed);
        Assert.Empty(why.Fixes);
        Assert.Contains("so permissions aren't what's stopping them", why.ToString());
    }

    [Fact]
    public void Search()
    {
        var manager = new Fixture().Manager;
        Assert.Equal("attachment.save", manager.Find("saving or save attachments?")[0].Key);
        Assert.Equal("attachment.save", manager.Find("Why can't they save an attachment")[0].Key);
        Assert.Equal(["product.price"], manager.Find("pricing").Select(item => item.Key));
        Assert.Empty(manager.Find("why can't the user"));
        Assert.Empty(manager.Find("holiday"));
    }

    [Fact]
    public async Task Who_can()
    {
        var fixture = new Fixture();
        await fixture.Manager.User(Acme, "sue").Set(DocumentPermissions.Attachments, Access.Write).SaveAsync();
        Assert.Equal(["sue"], await fixture.Manager.WhoCanAsync(Acme, DocumentPermissions.SaveAttachment, ["bob", "sue", "tim"]));
        Assert.Equal(1, fixture.Store.Loads);
    }
}
