using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using PutridParrot.MultiTenant;
using PutridParrot.Permissions.AspNetCore;

namespace PutridParrot.Permissions.MultiTenant;

/// <summary>Connects PutridParrot.Permissions to PutridParrot.MultiTenant.</summary>
public static class PermissionsMultiTenantExtensions
{
    /// <summary>
    /// Uses the current tenant as the company, and takes the user from the claims of whoever is signed in. Put
    /// <c>UseMultiTenant</c> before <c>UseAuthorization</c>: with no tenant, everything is refused.
    /// </summary>
    /// <remarks>In background work there is nobody signed in. Use <see cref="IPermissionManager.ForUserAsync"/> there.</remarks>
    /// <param name="builder">The builder.</param>
    /// <param name="userClaim">The claim that holds the user's id.</param>
    public static PermissionsBuilder CompanyFromTenant(this PermissionsBuilder builder, string userClaim = ClaimTypes.NameIdentifier)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(userClaim);
        builder.AddEndpointPermissions();
        builder.Services.Replace(ServiceDescriptor.Scoped<IPermissionSubject>(services => new TenantPermissionSubject(
            services.GetRequiredService<ITenantContext>(), services.GetRequiredService<IHttpContextAccessor>(), userClaim)));
        return builder;
    }
}

internal sealed class TenantPermissionSubject(ITenantContext tenant, IHttpContextAccessor http, string userClaim) : IPermissionSubject
{
    public PermissionSubject? Current =>
        tenant.TenantId is { } companyId && http.HttpContext?.User.FindSignedInClaim(userClaim) is { Length: > 0 } userId
            ? new(companyId, userId)
            : null;
}
