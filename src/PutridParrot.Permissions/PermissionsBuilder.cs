using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace PutridParrot.Permissions;

/// <summary>Configures permissions. The other packages add their options to it as extension methods.</summary>
public sealed class PermissionsBuilder(IServiceCollection services)
{
    /// <summary>The application's services.</summary>
    public IServiceCollection Services { get; } = services;

    /// <summary>Uses a store of your own.</summary>
    public PermissionsBuilder UseStore<TStore>() where TStore : class, IPermissionStore
    {
        Services.Replace(ServiceDescriptor.Scoped<IPermissionStore, TStore>());
        return this;
    }

    /// <summary>Sets what says who is signed in, and for which company.</summary>
    public PermissionsBuilder UseSubject<TSubject>() where TSubject : class, IPermissionSubject
    {
        Services.Replace(ServiceDescriptor.Scoped<IPermissionSubject, TSubject>());
        return this;
    }
}

/// <summary>Registers permissions.</summary>
public static class PermissionsServiceCollectionExtensions
{
    /// <summary>
    /// Adds <see cref="ICurrentPermissions"/> and <see cref="IPermissionManager"/>. Settings are kept in memory until you
    /// choose a store, and everything is refused until you say where the current user comes from. It can be called more
    /// than once, so each part of an app can add its own permissions.
    /// </summary>
    /// <exception cref="PermissionException">Something is declared wrongly, such as two permissions with the same key.</exception>
    public static PermissionsBuilder AddPermissions(this IServiceCollection services, Action<PermissionCatalogBuilder> define)
    {
        if (services.FirstOrDefault(service => service.ServiceType == typeof(PermissionCatalog))?.ImplementationInstance is not PermissionCatalog catalog)
            services.AddSingleton(catalog = new PermissionCatalog());
        catalog.Add(define, checkRecords: true);

        services.AddLogging();
        services.TryAddSingleton<IPermissionStore, InMemoryPermissionStore>();
        services.TryAddScoped<IPermissionSubject, NoPermissionSubject>();
        services.TryAddScoped<PermissionLoader>();
        services.TryAddScoped<ICurrentPermissions, CurrentPermissions>();
        services.TryAddScoped<IPermissionManager, PermissionManager>();
        return new(services);
    }
}
