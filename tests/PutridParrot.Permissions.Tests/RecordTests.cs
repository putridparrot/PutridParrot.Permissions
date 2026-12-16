using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public class RecordTests
{
    private readonly Fixture _fixture = new();
    private readonly Invoice _invoice = new() { Id = 1042, CompanyId = Acme };

    private Task CompanyCanEditAsync() => _fixture.Manager.Company(Acme).Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();

    [Fact]
    public async Task One_user_can_be_kept_from_editing_one_invoice()
    {
        await CompanyCanEditAsync();
        await _fixture.Manager.User(Acme, "bob").On(_invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();

        var bob = await _fixture.Permissions.ForAsync(_invoice);
        Assert.True(bob.CanRead(InvoicePermissions.Invoice));
        Assert.False(bob.CanWrite(InvoicePermissions.Invoice));
        Assert.False(bob.Can(InvoicePermissions.Edit));

        Assert.True((await _fixture.Permissions.ForAsync(new Invoice { Id = 1043, CompanyId = Acme })).CanWrite(InvoicePermissions.Invoice));
        Assert.True((await _fixture.Manager.ForUserAsync(Acme, "sue", _invoice)).CanWrite(InvoicePermissions.Invoice));
        Assert.True((await _fixture.Permissions.GetAsync()).CanWrite(InvoicePermissions.Invoice)); // the general answer
    }

    [Fact]
    public async Task An_exception_can_give_more_and_the_users_beats_everyones()
    {
        await _fixture.Manager.Company(Acme).On(_invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();
        await _fixture.Manager.User(Acme, "sue").On(_invoice).Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();

        Assert.Equal(Access.Read, (await _fixture.Bob(_invoice)).AccessTo(InvoicePermissions.Invoice));
        Assert.Equal(Access.Write, (await _fixture.Manager.ForUserAsync(Acme, "sue", _invoice)).AccessTo(InvoicePermissions.Invoice));
    }

    [Fact]
    public async Task No_setting_gets_past_a_rule()
    {
        _invoice.IsPaid = true;
        await CompanyCanEditAsync();
        await _fixture.Manager.User(Acme, "bob").Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();
        await _fixture.Manager.User(Acme, "bob").On(_invoice).Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();

        var why = await _fixture.Manager.WhyAsync(Acme, "bob", InvoicePermissions.Edit, _invoice);

        Assert.False(why.IsAllowed);
        Assert.Empty(why.Fixes);
        Assert.Contains("No setting can allow this, because of a rule in code: \"Paid invoices can't be edited\".", why.ToString());
        Assert.Equal("rule", why.User.Explain(InvoicePermissions.Invoice).DecidedBy);
    }

    [Fact]
    public async Task A_rule_never_gives_access()
    {
        _invoice.IsPaid = true; // limited to Read, but bob has None
        Assert.False((await _fixture.Bob(_invoice)).CanRead(InvoicePermissions.Invoice));
    }

    [Fact]
    public async Task A_rule_can_depend_on_the_user()
    {
        await CompanyCanEditAsync();
        _invoice.CreatedBy = "bob";
        Assert.False((await _fixture.Bob(_invoice)).CanWrite(InvoicePermissions.Invoice));
        Assert.True((await _fixture.Manager.ForUserAsync(Acme, "sue", _invoice)).CanWrite(InvoicePermissions.Invoice));
    }

    [Fact]
    public async Task Changing_a_record_after_the_check_is_loaded_makes_no_difference()
    {
        await CompanyCanEditAsync();
        _invoice.IsPaid = true;
        var bob = await _fixture.Bob(_invoice);
        _invoice.IsPaid = false;
        Assert.False(bob.CanWrite(InvoicePermissions.Invoice));
    }

    [Fact]
    public async Task A_rule_that_fails_refuses_access_and_is_logged()
    {
        var broken = Permission.Access("broken").Default(Access.Write).LimitWhen<Invoice>(i => i.CreatedBy!.Length > 3, Access.Read, "Long names");
        BrokenPermissions.Broken = broken;
        var fixture = new Fixture(typeof(BrokenPermissions));

        var bob = await fixture.Bob(_invoice);

        Assert.Equal(Access.None, bob.AccessTo(broken));
        Assert.Contains(fixture.Log, line => line.Contains("\"Long names\" for 'broken' failed on invoice 1042"));
    }

    public static class BrokenPermissions
    {
        public static AccessPermission? Broken { get; set; }
    }

    [Fact]
    public async Task Another_companys_record_is_refused()
    {
        await CompanyCanEditAsync();
        var theirs = new Invoice { Id = 1042, CompanyId = Globex };

        var bob = await _fixture.Permissions.ForAsync(theirs);
        Assert.False(bob.CanRead(InvoicePermissions.Invoice));
        Assert.Contains("belongs to another company", bob.Explain(InvoicePermissions.Invoice).Sentence);
        Assert.Throws<PermissionException>(() => _fixture.Manager.User(Acme, "bob").On(theirs));
    }

    [Fact]
    public async Task Many_records_load_together_and_match_one_at_a_time()
    {
        await CompanyCanEditAsync();
        await _fixture.Manager.User(Acme, "bob").On(_invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();
        var invoices = Enumerable.Range(1030, 30).Select(id => new Invoice { Id = id, CompanyId = id == 1050 ? Globex : Acme, IsPaid = id % 7 == 0 }).ToList();

        var together = await _fixture.Permissions.ForManyAsync(invoices);
        Assert.Equal(1, _fixture.Store.RecordLoads);

        for (var i = 0; i < invoices.Count; i++)
        {
            Assert.Equal(invoices[i].Id.ToString(), together[i].Record!.Id);
            Assert.Equal((await _fixture.Permissions.ForAsync(invoices[i])).ToResult().Values, together[i].ToResult().Values);
        }

        Assert.Empty(await _fixture.Permissions.ForManyAsync([]));
    }

    [Fact]
    public async Task Forgetting_a_record_removes_its_exceptions()
    {
        await CompanyCanEditAsync();
        await _fixture.Manager.User(Acme, "bob").On(_invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();
        await _fixture.Manager.ForgetRecordAsync(_invoice);
        Assert.True((await _fixture.Bob(_invoice)).CanWrite(InvoicePermissions.Invoice));
    }

    [Fact]
    public async Task Why_cant_bob_edit_invoice_1042()
    {
        _invoice.IsPaid = true;
        await CompanyCanEditAsync();
        await _fixture.Manager.User(Acme, "bob").On(_invoice).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();

        var why = await _fixture.Manager.WhyAsync(Acme, "bob", InvoicePermissions.Invoice, _invoice);

        Assert.Equal("""
            bob can see invoice 1042 but can't edit it.
              code               None     replaced by company
              company            Write    replaced by record
              user               not set
              record (everyone)  not set
              record (bob)       Read   ◄ decided here
              rule               Read     "Paid invoices can't be edited" would also stop this

            No setting can allow this, because of a rule in code: "Paid invoices can't be edited".
            """.ReplaceLineEndings("\n"), why.ToString());
    }

    [Fact]
    public async Task A_general_question_points_out_that_records_can_differ()
    {
        Assert.Contains("ask about that record too", (await _fixture.Manager.WhyAsync(Acme, "bob", InvoicePermissions.Edit)).ToString());
        Assert.DoesNotContain("ask about that record too", (await _fixture.Manager.WhyAsync(Acme, "bob", ProductPermissions.Price)).ToString());
    }

    [Fact]
    public async Task Actions_have_rules_too()
    {
        await _fixture.Manager.Company(Acme).Allow(InvoicePermissions.Send).SaveAsync();
        Assert.True((await _fixture.Bob(_invoice)).Can(InvoicePermissions.Send));
        _invoice.Total = 0;
        Assert.False((await _fixture.Bob(_invoice)).Can(InvoicePermissions.Send));
    }
}
