using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using PutridParrot.Permissions.Client;
using static PutridParrot.Permissions.Tests.Fixture;

namespace PutridParrot.Permissions.Tests;

public sealed class ClientTests : IAsyncLifetime
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), $"permissions-tests-{Guid.NewGuid():N}");
    private readonly Clock _clock = new();
    private TestServerFixture _server = null!;
    private Network _network = null!;

    public async Task InitializeAsync()
    {
        _server = await TestServerFixture.StartAsync();
        _network = new Network { InnerHandler = _server.CreateHandler() };
        await _server.ManageAsync(async manager =>
        {
            await manager.Company(Acme).Set(ProductPermissions.Price, Access.Read).Set(InvoicePermissions.Invoice, Access.Write).SaveAsync();
            await manager.User(Acme, "bob").Set(ProductPermissions.Price, Access.Write).Allow(ProductPermissions.Approve).SaveAsync();
        });
    }

    public async Task DisposeAsync()
    {
        await _server.DisposeAsync();
        if (Directory.Exists(_folder))
            Directory.Delete(_folder, recursive: true);
    }

    private PermissionsClient ClientFor(string user = "bob") => new(
        _server.CreateClient(user, through: _network),
        PermissionCatalog.Create(p => p.Define(typeof(ProductPermissions)).Define(typeof(DocumentPermissions)).Define(typeof(InvoicePermissions))),
        new() { CacheFolder = _folder }, _clock);

    [Fact]
    public async Task Gives_the_same_answers_as_the_server()
    {
        var client = ClientFor();
        var changes = 0;
        client.Changed += (_, _) => changes++;
        Assert.False(client.Current.CanRead(ProductPermissions.Name));

        await client.LoadAsync(Acme, "bob");

        await _server.ManageAsync(async manager =>
            Assert.Equal((await manager.ForUserAsync(Acme, "bob")).ToResult().Values, client.Current.ToResult().Values));
        Assert.True(client.Current.CanWrite(ProductPermissions.Price));
        Assert.True(client.Current.Can(ProductPermissions.Approve));
        Assert.False(client.Current.Can(DocumentPermissions.SaveAttachment));
        Assert.False(client.IsOffline);
        Assert.True(changes > 0);
        Assert.Contains("Write   can see and edit", client.Current.ToTree().ToString());
        Assert.DoesNotContain("decided here", client.Current.ToTree().ToString());
    }

    [Theory, InlineData(0), InlineData(503)]
    public async Task Uses_the_saved_copy_offline_until_it_is_too_old(int status)
    {
        await ClientFor().LoadAsync(Acme, "bob");
        _network.Status = status;

        var restarted = ClientFor();
        await restarted.LoadAsync(Acme, "bob");
        Assert.True(restarted.IsOffline);
        Assert.True(restarted.Current.CanWrite(ProductPermissions.Price));

        _clock.Now += TimeSpan.FromDays(8);
        await restarted.LoadAsync(Acme, "bob");
        Assert.False(restarted.Current.CanRead(ProductPermissions.Price));

        _clock.Now -= TimeSpan.FromDays(9); // putting the clock back doesn't help
        await restarted.LoadAsync(Acme, "bob");
        Assert.False(restarted.Current.CanRead(ProductPermissions.Price));
    }

    [Fact]
    public async Task Never_uses_another_users_or_companys_copy()
    {
        var client = ClientFor();
        await client.LoadAsync(Acme, "bob");
        _network.Status = 0;
        Assert.False((await client.LoadAsync(Acme, "sue")).CanRead(ProductPermissions.Price));
        Assert.False((await client.LoadAsync(Globex, "bob")).CanRead(ProductPermissions.Price));

        // Nor if the file is renamed to look like theirs.
        _network.Status = null;
        await ClientFor("sue").LoadAsync(Acme, "sue");
        var files = Directory.GetFiles(_folder);
        Assert.Equal(2, files.Length);
        var contents = files.Select(File.ReadAllText).ToArray();
        File.WriteAllText(files[0], contents[1]);
        File.WriteAllText(files[1], contents[0]);
        _network.Status = 0;
        Assert.False((await ClientFor().LoadAsync(Acme, "bob")).CanRead(ProductPermissions.Name));
    }

    [Theory, InlineData(401), InlineData(403)]
    public async Task Being_refused_removes_the_copy(int status)
    {
        var client = ClientFor();
        await client.LoadAsync(Acme, "bob");
        _network.Status = status;
        Assert.False((await client.LoadAsync(Acme, "bob")).CanRead(ProductPermissions.Price));
        _network.Status = 0;
        Assert.False((await client.LoadAsync(Acme, "bob")).CanRead(ProductPermissions.Price));
    }

    [Fact]
    public async Task A_server_error_keeps_what_this_user_had_but_never_what_another_had()
    {
        var client = ClientFor();
        await client.LoadAsync(Acme, "bob");
        _network.Status = 500;
        await Assert.ThrowsAsync<HttpRequestException>(() => client.LoadAsync(Acme, "bob"));
        Assert.True(client.Current.CanWrite(ProductPermissions.Price));
        await Assert.ThrowsAsync<HttpRequestException>(() => client.LoadAsync(Acme, "sue"));
        Assert.False(client.Current.CanRead(ProductPermissions.Price));
    }

    [Fact]
    public async Task An_answer_for_someone_else_is_refused()
    {
        var client = ClientFor("sue"); // signed in as sue, but the app thinks it is bob
        Assert.False((await client.LoadAsync(Acme, "bob")).CanRead(ProductPermissions.Name));
    }

    [Fact]
    public async Task Signing_out_clears_everything()
    {
        var client = ClientFor();
        await client.LoadAsync(Acme, "bob");
        await client.ClearAsync();
        Assert.False(client.Current.CanRead(ProductPermissions.Name));
        Assert.Empty(Directory.GetFiles(_folder));
    }

    [Fact]
    public async Task Reads_the_permissions_sent_with_a_record()
    {
        var result = await _server.CreateClient().GetFromJsonAsync<PermissionResult>("/invoices/1043");
        var access = ClientFor().Read(result!);
        Assert.Equal("1043", access.Record!.Id);
        Assert.True(access.CanWrite(InvoicePermissions.Invoice));
    }

    [Fact]
    public async Task Apps_are_given_the_interface()
    {
        var services = new ServiceCollection();
        services.AddPermissionsClient(p => p.Define(typeof(ProductPermissions)), _ => _server.CreateClient(through: _network));
        await using var provider = services.BuildServiceProvider();

        var client = provider.GetRequiredService<IPermissionsClient>();

        Assert.Same(client, provider.GetRequiredService<IPermissionsClient>());
        Assert.True((await client.LoadAsync(Acme, "bob")).CanWrite(ProductPermissions.Price));
    }

    [Fact]
    public void A_view_model_can_be_tested_without_a_server()
    {
        var catalog = PermissionCatalog.Create(p => p.Define(typeof(ProductPermissions)));
        var bob = new PermissionSubject(Acme, "bob");
        var client = new FakeClient { Current = UserPermissions.Create(catalog, bob) };
        var model = new ProductViewModel(client);
        Assert.False(model.CanEditPrice);
        Assert.True(client.Current.CanRead(ProductPermissions.Name)); // the default in code

        client.Replace(UserPermissions.Create(catalog, bob, p => p.Set(ProductPermissions.Price, Access.Write).Allow(ProductPermissions.Approve)));

        Assert.True(model.CanEditPrice);
        Assert.True(client.Current.Can(ProductPermissions.Approve));
        Assert.Equal(1, model.Updates);
        Assert.Throws<PermissionException>(() => UserPermissions.Create(catalog, bob, p => p.Set(InvoicePermissions.Invoice, Access.Read)));
    }

    private sealed class ProductViewModel
    {
        private readonly IPermissionsClient _permissions;

        public ProductViewModel(IPermissionsClient permissions)
        {
            _permissions = permissions;
            permissions.Changed += (_, _) => Updates++;
        }

        public int Updates { get; private set; }
        public bool CanEditPrice => _permissions.Current.CanWrite(ProductPermissions.Price);
    }

    /// <summary>What a mocking library would make.</summary>
    private sealed class FakeClient : IPermissionsClient
    {
        public required UserPermissions Current { get; set; }
        public bool IsOffline => false;
        public event EventHandler? Changed;
        public Task<UserPermissions> LoadAsync(Guid companyId, string userId, CancellationToken cancellationToken = default) => Task.FromResult(Current);
        public Task ClearAsync() => Task.CompletedTask;
        public UserPermissions Read(PermissionResult result) => Current;

        public void Replace(UserPermissions permissions)
        {
            Current = permissions;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    /// <summary>Null is connected, 0 is unreachable, and anything else is what the server answers.</summary>
    private sealed class Network : DelegatingHandler
    {
        public int? Status { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Status switch
        {
            null => base.SendAsync(request, cancellationToken),
            0 => throw new HttpRequestException("No network"),
            { } status => Task.FromResult(new HttpResponseMessage((HttpStatusCode)status) { RequestMessage = request }),
        };
    }
}
