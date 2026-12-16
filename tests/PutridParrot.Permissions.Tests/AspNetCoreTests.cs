using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using PutridParrot.MultiTenant;
using PutridParrot.Permissions.AspNetCore;
using PutridParrot.Permissions.MultiTenant;
using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public class AspNetCoreTests
{
    [Fact]
    public async Task Endpoints_give_401_403_or_200_and_follow_changes_at_once()
    {
        await using var server = await TestServerFixture.StartAsync();
        var bob = server.CreateClient();
        foreach (var path in new[] { "/read", "/write", "/allowed", "/task" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await server.CreateClient(user: null).GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await bob.GetAsync(path)).StatusCode);
        }

        await server.ManageAsync(manager => manager.User(Acme, "bob").Set(ProductPermissions.Price, Access.Read).SaveAsync());
        Assert.Equal(HttpStatusCode.OK, (await bob.GetAsync("/read")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await bob.GetAsync("/write")).StatusCode);

        await server.ManageAsync(manager => manager.User(Acme, "bob")
            .Set(ProductPermissions.Price, Access.Write).Allow(ProductPermissions.Approve).Set(DocumentPermissions.Attachments, Access.Write).SaveAsync());
        foreach (var path in new[] { "/read", "/write", "/allowed", "/task" })
            Assert.Equal(HttpStatusCode.OK, (await bob.GetAsync(path)).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await server.CreateClient(company: Globex).GetAsync("/read")).StatusCode);
    }

    [Fact]
    public async Task Refusals_are_logged_with_the_reason()
    {
        await using var server = await TestServerFixture.StartAsync();
        await server.CreateClient().GetAsync("/task");
        var line = Assert.Single(server.Log, line => line.StartsWith("Refused user"));
        Assert.Contains($"bob of company {Acme}: attachment.save", line);
        Assert.Contains("needs Write on document.attachments", line);
        Assert.DoesNotContain("needs Read", line);

        server.Log.Clear();
        await server.CreateClient().GetAsync("/invoices/1042");
        Assert.Contains("record invoice 1042", Assert.Single(server.Log, line => line.StartsWith("Refused user")));
    }

    [Fact]
    public async Task One_record_can_be_refused()
    {
        await using var server = await TestServerFixture.StartAsync();
        await server.ManageAsync(async manager =>
        {
            await manager.Company(Acme).Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();
            await manager.User(Acme, "bob").On(new Invoice { Id = 1042, CompanyId = Acme }).Set(InvoicePermissions.Invoice, Access.Read).SaveAsync();
        });

        Assert.Equal(HttpStatusCode.Forbidden, (await server.CreateClient().GetAsync("/invoices/1042")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await server.CreateClient().GetAsync("/invoices/1043")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await server.CreateClient("sue").GetAsync("/invoices/1042")).StatusCode);
    }

    [Fact]
    public async Task Without_one_clear_company_everything_is_refused()
    {
        await using var server = await TestServerFixture.StartAsync();
        await server.ManageAsync(manager => manager.Company(Acme).Set(ProductPermissions.Price, Access.Write).SaveAsync());

        var none = server.CreateClient(company: Guid.Empty);
        var two = server.CreateClient();
        two.DefaultRequestHeaders.Add("X-Company", Globex.ToString());
        foreach (var client in new[] { none, two })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/read")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/permissions")).StatusCode);
        }
    }

    [Fact]
    public async Task The_permissions_endpoint_sends_results_without_reasons()
    {
        await using var server = await TestServerFixture.StartAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.CreateClient(user: null).GetAsync("/permissions")).StatusCode);

        var response = await server.CreateClient().GetAsync("/permissions");
        Assert.True(response.Headers.CacheControl!.NoStore);
        var json = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"product.name\":\"Read\"", json);
        Assert.DoesNotContain("code", json);
    }

    [Fact]
    public async Task Protecting_an_endpoint_with_an_unregistered_permission_is_found_at_once()
    {
        var error = await Record.ExceptionAsync(async () =>
        {
            await using var server = await TestServerFixture.StartAsync(map: app => app.MapGet("/typo", () => "ok").RequireRead(Permission.Access("product.prise")));
            await server.CreateClient().GetAsync("/read"); // any request, not just to the one with the mistake
        });
        Assert.Contains("'product.prise' isn't registered", error!.ToString());
    }

    [Fact]
    public async Task The_company_can_come_from_the_tenant()
    {
        await using var server = await TestServerFixture.StartAsync(
            permissions =>
            {
                permissions.Services.AddMultiTenant();
                permissions.CompanyFromTenant();
            },
            // Stands in for UseMultiTenant.
            app => app.Use((http, next) =>
            {
                if (Guid.TryParse(http.Request.Query["tenant"], out var tenant))
                    http.RequestServices.GetRequiredService<ITenantContext>().Set(tenant);
                return next(http);
            }));
        await server.ManageAsync(manager => manager.Company(Globex).Set(ProductPermissions.Price, Access.Read).SaveAsync());

        // The company claim says Acme, and is ignored.
        Assert.Equal(HttpStatusCode.OK, (await server.CreateClient().GetAsync($"/read?tenant={Globex}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await server.CreateClient().GetAsync($"/read?tenant={Acme}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await server.CreateClient().GetAsync("/read")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await server.CreateClient(user: null).GetAsync($"/read?tenant={Globex}")).StatusCode);
    }
}
