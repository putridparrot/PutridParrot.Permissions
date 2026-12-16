using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace PutridParrot.Permissions.EntityFrameworkCore;

/// <summary>Keeps permission settings in an Entity Framework Core database.</summary>
public static class PermissionsEntityFrameworkCoreExtensions
{
    /// <summary>Adds the tables for permission settings. Call it in <c>OnModelCreating</c>, then add a migration.</summary>
    /// <param name="builder">The model builder.</param>
    /// <param name="schema">The schema to put the tables in, or null for the default.</param>
    public static ModelBuilder ApplyPermissions(this ModelBuilder builder, string? schema = null)
    {
        // Lengths keep every key within the 900 bytes SQL Server allows. The core library enforces the same limits.
        builder.Entity<CompanyPermissionRow>(row =>
        {
            row.ToTable("CompanyPermissions", schema);
            row.HasKey(r => new { r.CompanyId, r.Permission });
            row.Property(r => r.Permission).HasMaxLength(100);
            row.Property(r => r.Value).HasMaxLength(10);
        });
        builder.Entity<RolePermissionRow>(row =>
        {
            row.ToTable("RolePermissions", schema);
            row.HasKey(r => new { r.CompanyId, r.Role, r.Permission });
            row.Property(r => r.Role).HasMaxLength(100);
            row.Property(r => r.Permission).HasMaxLength(100);
            row.Property(r => r.Value).HasMaxLength(10);
        });
        builder.Entity<RoleMemberRow>(row =>
        {
            row.ToTable("PermissionRoleMembers", schema);
            row.HasKey(r => new { r.CompanyId, r.UserId, r.Role });
            row.Property(r => r.UserId).HasMaxLength(128);
            row.Property(r => r.Role).HasMaxLength(100);
        });
        builder.Entity<UserPermissionRow>(row =>
        {
            row.ToTable("UserPermissions", schema);
            row.HasKey(r => new { r.CompanyId, r.UserId, r.Permission });
            row.Property(r => r.UserId).HasMaxLength(128);
            row.Property(r => r.Permission).HasMaxLength(100);
            row.Property(r => r.Value).HasMaxLength(10);
        });
        builder.Entity<RecordPermissionRow>(row =>
        {
            row.ToTable("RecordPermissions", schema);
            row.HasKey(r => new { r.CompanyId, r.RecordType, r.RecordId, r.UserId, r.Permission });
            row.Property(r => r.RecordType).HasMaxLength(50);
            row.Property(r => r.RecordId).HasMaxLength(100);
            row.Property(r => r.UserId).HasMaxLength(128);
            row.Property(r => r.Permission).HasMaxLength(100);
            row.Property(r => r.Value).HasMaxLength(10);
        });
        return builder;
    }

    /// <summary>Keeps settings in <typeparamref name="TContext"/>, whose <c>OnModelCreating</c> must call <see cref="ApplyPermissions"/>.</summary>
    public static PermissionsBuilder AddEntityFrameworkStore<TContext>(this PermissionsBuilder builder) where TContext : DbContext
    {
        builder.Services.Replace(ServiceDescriptor.Singleton<IPermissionStore, EntityFrameworkPermissionStore<TContext>>());
        return builder;
    }
}

internal sealed class CompanyPermissionRow
{
    public Guid CompanyId { get; set; }
    public required string Permission { get; set; }
    public required string Value { get; set; }
}

internal sealed class RolePermissionRow
{
    public Guid CompanyId { get; set; }
    public required string Role { get; set; }
    public required string Permission { get; set; }
    public required string Value { get; set; }
}

internal sealed class RoleMemberRow
{
    public Guid CompanyId { get; set; }
    public required string UserId { get; set; }
    public required string Role { get; set; }
}

internal sealed class UserPermissionRow
{
    public Guid CompanyId { get; set; }
    public required string UserId { get; set; }
    public required string Permission { get; set; }
    public required string Value { get; set; }
}

internal sealed class RecordPermissionRow
{
    /// <summary>Stands for everyone in the company, as part of a key can't be null.</summary>
    public const string Everyone = "";

    public Guid CompanyId { get; set; }
    public required string RecordType { get; set; }
    public required string RecordId { get; set; }
    public required string UserId { get; set; }
    public required string Permission { get; set; }
    public required string Value { get; set; }
}
