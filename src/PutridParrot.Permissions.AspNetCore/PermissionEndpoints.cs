using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace PutridParrot.Permissions.AspNetCore;

/// <summary>Protects endpoints with permissions, and sends a client its user's permissions.</summary>
public static class PermissionEndpointExtensions
{
    /// <summary>
    /// Refuses requests from users who can't see this: 401 when not signed in, otherwise 403. It doesn't know about
    /// particular records: for an endpoint that acts on one, load it and use <see cref="Refusal(UserPermissions, AccessPermission, Access)"/>.
    /// </summary>
    public static TBuilder RequireRead<TBuilder>(this TBuilder endpoints, AccessPermission permission) where TBuilder : IEndpointConventionBuilder =>
        endpoints.Require(new(permission, [new(permission, (int)Access.Read)]));

    /// <summary>Refuses requests from users who can't change this.</summary>
    /// <inheritdoc cref="RequireRead"/>
    public static TBuilder RequireWrite<TBuilder>(this TBuilder endpoints, AccessPermission permission) where TBuilder : IEndpointConventionBuilder =>
        endpoints.Require(new(permission, [new(permission, (int)Access.Write)]));

    /// <summary>Refuses requests from users who aren't allowed to do this.</summary>
    /// <inheritdoc cref="RequireRead"/>
    public static TBuilder RequireAllowed<TBuilder>(this TBuilder endpoints, ActionPermission permission) where TBuilder : IEndpointConventionBuilder =>
        endpoints.Require(new(permission, Requirement.Of(permission)));

    /// <summary>Refuses requests from users who lack anything this task needs.</summary>
    /// <inheritdoc cref="RequireRead"/>
    public static TBuilder RequireTask<TBuilder>(this TBuilder endpoints, PermissionTask task) where TBuilder : IEndpointConventionBuilder =>
        endpoints.Require(new(task, Requirement.Of(task)));

    /// <summary>
    /// A 403 to return from an endpoint if the user doesn't have this access, or null if they do. For checks on one record:
    /// <code>
    /// var access = await current.ForAsync(invoice);
    /// if (access.Refusal(InvoicePermissions.Invoice) is { } refusal)
    ///     return refusal;
    /// </code>
    /// </summary>
    public static IResult? Refusal(this UserPermissions user, AccessPermission permission, Access needed = Access.Write) =>
        Refusal(user, new PermissionRequirementSet(permission, [new(permission, AccessPermission.Level(needed))]));

    /// <inheritdoc cref="Refusal(UserPermissions, AccessPermission, Access)"/>
    public static IResult? Refusal(this UserPermissions user, ActionPermission permission) =>
        Refusal(user, new PermissionRequirementSet(permission, Requirement.Of(permission)));

    /// <inheritdoc cref="Refusal(UserPermissions, AccessPermission, Access)"/>
    public static IResult? Refusal(this UserPermissions user, PermissionTask task) =>
        Refusal(user, new PermissionRequirementSet(task, Requirement.Of(task)));

    /// <summary>
    /// Adds an endpoint that tells a client what its own signed-in user can do, for PutridParrot.Permissions.Client. It
    /// sends results only, never the reasons.
    /// </summary>
    public static RouteHandlerBuilder MapPermissions(this IEndpointRouteBuilder endpoints, string pattern = "/permissions") =>
        endpoints.MapGet(pattern, async (HttpContext http, ICurrentPermissions current, CancellationToken cancellationToken) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            var user = await current.GetAsync(cancellationToken);
            // A fixed format, whatever JSON options the app uses, as the client has to be able to read it.
            return user.Subject is null ? Results.StatusCode(StatusCodes.Status403Forbidden) : Results.Json(user.ToResult(), JsonSerializerOptions.Web);
        }).RequireAuthorization(policy => policy.RequireAuthenticatedUser());

    private static TBuilder Require<TBuilder>(this TBuilder endpoints, PermissionRequirementSet requirement) where TBuilder : IEndpointConventionBuilder
    {
        // Finds a permission that was never registered as the app starts, not when someone uses the endpoint.
        endpoints.Add(endpoint => endpoint.ApplicationServices.GetRequiredService<PermissionCatalog>().Registered(requirement.Item));
        return endpoints.RequireAuthorization(policy => policy.RequireAuthenticatedUser().AddRequirements(requirement));
    }

    private static PermissionRefusal? Refusal(UserPermissions user, PermissionRequirementSet requirement) =>
        requirement.IsMetBy(user) ? null : new PermissionRefusal(user, requirement);
}

internal sealed record PermissionRequirementSet(PermissionItem Item, IReadOnlyList<Requirement> Requirements) : IAuthorizationRequirement
{
    public bool IsMetBy(UserPermissions user)
    {
        // The item itself must be registered too, and not only what it needs.
        user.Catalog.Registered(Item);
        return Requirements.All(user.Meets);
    }

    public void LogRefusal(ILogger logger, UserPermissions user) => PermissionLog.Refused(logger, user.Subject?.UserId, user.Subject?.CompanyId, Item.Key, user.Record,
        user.RefusedBecause ?? string.Join("; ", Requirements.Where(requirement => !user.Meets(requirement))
            .Select(requirement => $"needs {requirement.Needed} on {requirement.Permission.Key}: {user.Explain(requirement.Permission)}")));
}

internal sealed class PermissionAuthorizationHandler(ICurrentPermissions current, ILoggerFactory loggers) : AuthorizationHandler<PermissionRequirementSet>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirementSet requirement)
    {
        if (context.User.Identities.All(identity => !identity.IsAuthenticated))
            return; // they will be asked to sign in, which isn't worth logging

        var user = await current.GetAsync();
        if (requirement.IsMetBy(user))
            context.Succeed(requirement);
        else
            requirement.LogRefusal(loggers.CreateLogger(PermissionLog.Category), user);
    }
}

internal sealed class PermissionRefusal(UserPermissions user, PermissionRequirementSet requirement) : IResult, IStatusCodeHttpResult
{
    public int? StatusCode => StatusCodes.Status403Forbidden;

    public Task ExecuteAsync(HttpContext httpContext)
    {
        requirement.LogRefusal(httpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(PermissionLog.Category), user);
        httpContext.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}

internal static partial class PermissionLog
{
    public const string Category = "PutridParrot.Permissions.Refused";

    [LoggerMessage(Level = LogLevel.Information, Message = "Refused user {UserId} of company {CompanyId}: {Item}, record {Record}. {Reason}")]
    public static partial void Refused(ILogger logger, string? userId, Guid? companyId, string item, RecordKey? record, string reason);
}
