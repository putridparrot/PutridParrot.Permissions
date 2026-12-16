using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PutridParrot.Permissions.AspNetCore;
using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

/// <summary>A small server. The X-User and X-Company headers stand in for signing in.</summary>
public sealed class TestServerFixture : IAsyncDisposable
{
    private readonly WebApplication _app;

    private TestServerFixture(WebApplication app) => _app = app;

    public List<string> Log { get; private set; } = [];

    public static async Task<TestServerFixture> StartAsync(Action<PermissionsBuilder>? configure = null, Action<WebApplication>? use = null, Action<WebApplication>? map = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        var log = new List<string>();
        builder.Logging.ClearProviders().AddProvider(new ListLogger(log));
        builder.Services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, HeaderAuthentication>("Test", null);
        var permissions = builder.Services.AddPermissions(p => p
            .Define(typeof(ProductPermissions)).Define(typeof(DocumentPermissions)).Define(typeof(InvoicePermissions))
            .Record<Invoice>("invoice", i => i.Id, i => i.CompanyId));
        (configure ?? (p => p.SubjectFromClaims("company_id")))(permissions);

        var app = builder.Build();
        app.UseAuthentication();
        use?.Invoke(app);
        app.UseAuthorization();
        app.MapPermissions();
        app.MapGet("/read", () => "ok").RequireRead(ProductPermissions.Price);
        app.MapGet("/write", () => "ok").RequireWrite(ProductPermissions.Price);
        app.MapGet("/allowed", () => "ok").RequireAllowed(ProductPermissions.Approve);
        app.MapGet("/task", () => "ok").RequireTask(DocumentPermissions.SaveAttachment);
        app.MapGet("/invoices/{id:int}", async (int id, ICurrentPermissions current) =>
        {
            var access = await current.ForAsync(new Invoice { Id = id, CompanyId = Acme });
            return access.Refusal(InvoicePermissions.Invoice) ?? Results.Ok(access.ToResult());
        }).RequireAuthorization();
        map?.Invoke(app);
        await app.StartAsync();

        var fixture = new TestServerFixture(app);
        fixture.Log = log;
        return fixture;
    }

    public HttpClient CreateClient(string? user = "bob", Guid? company = null, HttpMessageHandler? through = null)
    {
        var client = through is null ? _app.GetTestClient() : new HttpClient(through) { BaseAddress = new("http://localhost/") };
        if (user is not null)
            client.DefaultRequestHeaders.Add("X-User", user);
        if (company != Guid.Empty)
            client.DefaultRequestHeaders.Add("X-Company", (company ?? Acme).ToString());
        return client;
    }

    public HttpMessageHandler CreateHandler() => _app.GetTestServer().CreateHandler();

    public async Task ManageAsync(Func<IPermissionManager, Task> work)
    {
        await using var scope = _app.Services.CreateAsyncScope();
        await work(scope.ServiceProvider.GetRequiredService<IPermissionManager>());
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private sealed class HeaderAuthentication(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (Request.Headers["X-User"].ToString() is not { Length: > 0 } user)
                return Task.FromResult(AuthenticateResult.NoResult());
            var identity = new ClaimsIdentity([new(ClaimTypes.NameIdentifier, user), .. Request.Headers["X-Company"].Select(id => new Claim("company_id", id!))], Scheme.Name);
            return Task.FromResult(AuthenticateResult.Success(new(new ClaimsPrincipal(identity), Scheme.Name)));
        }
    }

    private sealed class ListLogger(List<string> log) : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Dispose() { }

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (log)
                log.Add(formatter(state, exception));
        }
    }
}
