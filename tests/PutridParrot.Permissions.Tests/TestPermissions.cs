using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace PutridParrot.Permissions.Tests;

public static class ProductPermissions
{
    public static readonly AccessPermission Name = Permission.Access("product.name").Describe("Product name").Default(Access.Read);
    public static readonly AccessPermission Price = Permission.Access("product.price").Describe("Product pricing");
    public static readonly ActionPermission Approve = Permission.Action("product.approve").Describe("Approve products");
}

public static class DocumentPermissions
{
    public static readonly AccessPermission Document = Permission.Access("document").Describe("Documents").Default(Access.Read);
    public static readonly AccessPermission Attachments = Permission.Access("document.attachments").Describe("Files on a document");

    public static readonly PermissionTask SaveAttachment = PermissionTask.Define("attachment.save")
        .Describe("Save an attachment").NeedsRead(Document).NeedsWrite(Attachments);
}

public static class InvoicePermissions
{
    public static readonly AccessPermission Invoice = Permission.Access("invoice").Describe("Invoices")
        .LimitWhen<Invoice>(i => i.IsPaid, Access.Read, "Paid invoices can't be edited")
        .LimitWhen<Invoice>((i, who) => i.CreatedBy == who.UserId, Access.Read, "You can't edit an invoice you created");

    public static readonly ActionPermission Send = Permission.Action("invoice.send").Describe("Send invoices")
        .DenyWhen<Invoice>(i => i.Total == 0, "An empty invoice can't be sent");

    public static readonly PermissionTask Edit = PermissionTask.Define("invoice.edit").Describe("Edit an invoice").NeedsWrite(Invoice);
}

public class Invoice
{
    public int Id { get; set; }
    public Guid CompanyId { get; set; }
    public string? CreatedBy { get; set; }
    public bool IsPaid { get; set; }
    public decimal? Total { get; set; } = 10;
}

/// <summary>The services, with the settings in memory, a subject that tests can change, and the log.</summary>
public sealed class Fixture : IPermissionSubject, ILoggerProvider, ILogger, IDisposable
{
    public static readonly Guid Acme = new("aaaaaaaa-0000-0000-0000-000000000001");
    public static readonly Guid Globex = new("bbbbbbbb-0000-0000-0000-000000000002");

    private readonly ServiceProvider _services;

    public Fixture(params Type[] define)
    {
        var services = new ServiceCollection();
        services.AddLogging(logging => logging.AddProvider(this));
        services.AddSingleton<IPermissionStore>(Store);
        services.AddSingleton<IPermissionSubject>(this);
        services.AddPermissions(p =>
        {
            foreach (var type in define.Length > 0 ? define : [typeof(ProductPermissions), typeof(DocumentPermissions), typeof(InvoicePermissions)])
#pragma warning disable IL2072 // Not trimmed.
                p.Define(type);
#pragma warning restore IL2072
            p.Record<Invoice>("invoice", i => i.Id, i => i.CompanyId);
        });
        _services = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
        Scope = _services.CreateScope().ServiceProvider;
    }

    public CountingStore Store { get; } = new();
    public IServiceProvider Scope { get; }
    public List<string> Log { get; } = [];
    public PermissionSubject? Current { get; set; } = new(Acme, "bob");

    public IPermissionManager Manager => Scope.GetRequiredService<IPermissionManager>();
    public ICurrentPermissions Permissions => Scope.GetRequiredService<ICurrentPermissions>();
    public Task<UserPermissions> Bob(object? record = null) => Manager.ForUserAsync(Acme, "bob", record);

    ILogger ILoggerProvider.CreateLogger(string categoryName) => this;
    IDisposable? ILogger.BeginScope<TState>(TState state) => null;
    bool ILogger.IsEnabled(LogLevel logLevel) => true;
    void ILogger.Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => Log.Add(formatter(state, exception));
    void IDisposable.Dispose() { }
}

public sealed class CountingStore : IPermissionStore
{
    private readonly InMemoryPermissionStore _inner = new();
    public int Loads { get; private set; }
    public int RecordLoads { get; private set; }

    public Task<IReadOnlyList<PermissionSetting>> LoadAsync(Guid companyId, IReadOnlyCollection<string> roles, IReadOnlyCollection<string> userIds, CancellationToken cancellationToken = default)
    {
        Loads++;
        return _inner.LoadAsync(companyId, roles, userIds, cancellationToken);
    }

    public Task<IReadOnlyList<PermissionSetting>> LoadRecordsAsync(Guid companyId, IReadOnlyCollection<string> userIds, string recordType,
        IReadOnlyCollection<string> recordIds, CancellationToken cancellationToken = default)
    {
        RecordLoads++;
        return _inner.LoadRecordsAsync(companyId, userIds, recordType, recordIds, cancellationToken);
    }

    public Task SaveAsync(IReadOnlyCollection<PermissionSetting> changes, CancellationToken cancellationToken = default) => _inner.SaveAsync(changes, cancellationToken);

    public Task ForgetRecordAsync(Guid companyId, RecordKey record, CancellationToken cancellationToken = default) => _inner.ForgetRecordAsync(companyId, record, cancellationToken);

    public Task<IReadOnlyList<string>> LoadRolesAsync(Guid companyId, CancellationToken cancellationToken = default) => _inner.LoadRolesAsync(companyId, cancellationToken);

    public Task<IReadOnlyList<RoleMember>> LoadMembersAsync(Guid companyId, IReadOnlyCollection<string>? userIds, CancellationToken cancellationToken = default) =>
        _inner.LoadMembersAsync(companyId, userIds, cancellationToken);

    public Task SaveMemberAsync(RoleMember member, bool isMember, CancellationToken cancellationToken = default) => _inner.SaveMemberAsync(member, isMember, cancellationToken);

    public Task DeleteRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default) => _inner.DeleteRoleAsync(companyId, role, cancellationToken);
}
