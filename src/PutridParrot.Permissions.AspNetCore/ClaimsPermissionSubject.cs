using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace PutridParrot.Permissions.AspNetCore;

/// <summary>Adds permissions to ASP.NET Core.</summary>
public static class PermissionsAspNetCoreExtensions
{
    /// <summary>
    /// Takes the user and their company from the claims of whoever is signed in. If either claim is missing, or there are
    /// several different ones, everything is refused.
    /// </summary>
    /// <param name="builder">The builder.</param>
    /// <param name="companyClaim">The claim that holds the company's id, a <see cref="Guid"/>.</param>
    /// <param name="userClaim">The claim that holds the user's id. Use <c>sub</c> if your tokens keep their original claim names.</param>
    public static PermissionsBuilder SubjectFromClaims(this PermissionsBuilder builder, string companyClaim, string userClaim = ClaimTypes.NameIdentifier)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(companyClaim);
        ArgumentException.ThrowIfNullOrWhiteSpace(userClaim);
        builder.AddEndpointPermissions();
        builder.Services.Replace(ServiceDescriptor.Scoped<IPermissionSubject>(services =>
            new ClaimsPermissionSubject(services.GetRequiredService<IHttpContextAccessor>(), companyClaim, userClaim)));
        return builder;
    }

    /// <summary>
    /// Adds what <c>RequireRead</c> and the others need. <see cref="SubjectFromClaims"/> does this for you, so call it only
    /// if you use an <see cref="IPermissionSubject"/> of your own.
    /// </summary>
    public static PermissionsBuilder AddEndpointPermissions(this PermissionsBuilder builder)
    {
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddAuthorization();
        builder.Services.TryAddEnumerable(ServiceDescriptor.Scoped<IAuthorizationHandler, PermissionAuthorizationHandler>());
        return builder;
    }

    /// <summary>The one value of a claim, from identities that are really signed in, or null when there isn't exactly one.</summary>
    public static string? FindSignedInClaim(this ClaimsPrincipal principal, string claimType)
    {
        var values = principal.Identities.Where(identity => identity.IsAuthenticated)
            .SelectMany(identity => identity.FindAll(claimType)).Select(claim => claim.Value).Distinct().Take(2).ToList();
        return values.Count == 1 ? values[0] : null;
    }
}

internal sealed class ClaimsPermissionSubject(IHttpContextAccessor http, string companyClaim, string userClaim) : IPermissionSubject
{
    public PermissionSubject? Current =>
        http.HttpContext?.User is { } user
        && user.FindSignedInClaim(userClaim) is { Length: > 0 } userId
        && Guid.TryParse(user.FindSignedInClaim(companyClaim), out var companyId)
            ? new(companyId, userId)
            : null;
}
