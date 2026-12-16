using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace PutridParrot.Permissions.EntityFrameworkCore;

/// <summary>
/// Each call uses a context of its own, in its own scope. Sharing the request's context would save whatever else the app
/// had changed in it, and would fail when two checks run at once.
/// </summary>
internal sealed class EntityFrameworkPermissionStore<TContext>(IServiceScopeFactory scopes) : IPermissionStore where TContext : DbContext
{
    public Task<IReadOnlyList<PermissionSetting>> LoadAsync(Guid companyId, IReadOnlyCollection<string> roles, IReadOnlyCollection<string> userIds, CancellationToken cancellationToken = default) =>
        WithContextAsync<IReadOnlyList<PermissionSetting>>(async db =>
        {
            var company = await db.Set<CompanyPermissionRow>().AsNoTracking().Where(row => row.CompanyId == companyId).ToListAsync(cancellationToken);
            var inRoles = roles.Count == 0 ? [] : await db.Set<RolePermissionRow>().AsNoTracking()
                .Where(row => row.CompanyId == companyId && roles.Contains(row.Role)).ToListAsync(cancellationToken);
            var users = userIds.Count == 0 ? [] : await db.Set<UserPermissionRow>().AsNoTracking()
                .Where(row => row.CompanyId == companyId && userIds.Contains(row.UserId)).ToListAsync(cancellationToken);
            return
            [
                .. company.Select(row => new PermissionSetting(new(companyId), row.Permission, row.Value)),
                .. inRoles.Select(row => new PermissionSetting(new(companyId, Role: row.Role), row.Permission, row.Value)),
                .. users.Select(row => new PermissionSetting(new(companyId, row.UserId), row.Permission, row.Value)),
            ];
        });

    public Task<IReadOnlyList<PermissionSetting>> LoadRecordsAsync(Guid companyId, IReadOnlyCollection<string> userIds, string recordType,
        IReadOnlyCollection<string> recordIds, CancellationToken cancellationToken = default) =>
        WithContextAsync<IReadOnlyList<PermissionSetting>>(async db =>
        {
            string[] whose = [RecordPermissionRow.Everyone, .. userIds];
            var rows = await db.Set<RecordPermissionRow>().AsNoTracking()
                .Where(row => row.CompanyId == companyId && row.RecordType == recordType && recordIds.Contains(row.RecordId) && whose.Contains(row.UserId))
                .ToListAsync(cancellationToken);
            return [.. rows.Select(row => new PermissionSetting(
                new(companyId, row.UserId == RecordPermissionRow.Everyone ? null : row.UserId, new(row.RecordType, row.RecordId)), row.Permission, row.Value))];
        });

    public Task SaveAsync(IReadOnlyCollection<PermissionSetting> changes, CancellationToken cancellationToken = default) =>
        TwiceAsync(() => TrySaveAsync(changes, cancellationToken));

    public Task<IReadOnlyList<string>> LoadRolesAsync(Guid companyId, CancellationToken cancellationToken = default) =>
        WithContextAsync<IReadOnlyList<string>>(async db =>
        {
            var withSettings = await db.Set<RolePermissionRow>().Where(row => row.CompanyId == companyId).Select(row => row.Role).Distinct().ToListAsync(cancellationToken);
            var withMembers = await db.Set<RoleMemberRow>().Where(row => row.CompanyId == companyId).Select(row => row.Role).Distinct().ToListAsync(cancellationToken);
            return [.. withSettings.Union(withMembers)];
        });

    public Task<IReadOnlyList<RoleMember>> LoadMembersAsync(Guid companyId, IReadOnlyCollection<string>? userIds, CancellationToken cancellationToken = default) =>
        WithContextAsync<IReadOnlyList<RoleMember>>(async db =>
        {
            var rows = db.Set<RoleMemberRow>().AsNoTracking().Where(row => row.CompanyId == companyId);
            if (userIds is not null)
                rows = rows.Where(row => userIds.Contains(row.UserId));
            return [.. (await rows.ToListAsync(cancellationToken)).Select(row => new RoleMember(companyId, row.Role, row.UserId))];
        });

    public Task SaveMemberAsync(RoleMember member, bool isMember, CancellationToken cancellationToken = default) => TwiceAsync(() => WithContextAsync(async db =>
    {
        var row = await db.Set<RoleMemberRow>().FindAsync([member.CompanyId, member.UserId, member.Role], cancellationToken);
        if (isMember && row is null)
            db.Add(new RoleMemberRow { CompanyId = member.CompanyId, UserId = member.UserId, Role = member.Role });
        else if (!isMember && row is not null)
            db.Remove(row);
        return await db.SaveChangesAsync(cancellationToken);
    }));

    public Task DeleteRoleAsync(Guid companyId, string role, CancellationToken cancellationToken = default) => TwiceAsync(() => WithContextAsync(async db =>
    {
        db.RemoveRange(await db.Set<RolePermissionRow>().Where(row => row.CompanyId == companyId && row.Role == role).ToListAsync(cancellationToken));
        db.RemoveRange(await db.Set<RoleMemberRow>().Where(row => row.CompanyId == companyId && row.Role == role).ToListAsync(cancellationToken));
        return await db.SaveChangesAsync(cancellationToken); // one transaction, so both or neither
    }));

    public Task ForgetRecordAsync(Guid companyId, RecordKey record, CancellationToken cancellationToken = default) =>
        WithContextAsync(db => db.Set<RecordPermissionRow>()
            .Where(row => row.CompanyId == companyId && row.RecordType == record.Type && row.RecordId == record.Id)
            .ExecuteDeleteAsync(cancellationToken));

    private static async Task TwiceAsync(Func<Task> save)
    {
        try
        {
            await save();
        }
        catch (DbUpdateException)
        {
            // Most likely someone else added or removed the same row since it was read. Reading it again lets the last save win.
            await save();
        }
    }

    private Task<int> TrySaveAsync(IReadOnlyCollection<PermissionSetting> changes, CancellationToken cancellationToken) => WithContextAsync(async db =>
    {
        foreach (var (target, permission, value) in changes)
        {
            switch (target)
            {
                case { Record: { } record }:
                    var userId = target.UserId ?? RecordPermissionRow.Everyone;
                    Change(db, await db.Set<RecordPermissionRow>().FindAsync([target.CompanyId, record.Type, record.Id, userId, permission], cancellationToken), value,
                        (row, text) => row.Value = text,
                        text => new() { CompanyId = target.CompanyId, RecordType = record.Type, RecordId = record.Id, UserId = userId, Permission = permission, Value = text });
                    break;
                case { Role: { } role }:
                    Change(db, await db.Set<RolePermissionRow>().FindAsync([target.CompanyId, role, permission], cancellationToken), value,
                        (row, text) => row.Value = text,
                        text => new() { CompanyId = target.CompanyId, Role = role, Permission = permission, Value = text });
                    break;
                case { UserId: { } user }:
                    Change(db, await db.Set<UserPermissionRow>().FindAsync([target.CompanyId, user, permission], cancellationToken), value,
                        (row, text) => row.Value = text,
                        text => new() { CompanyId = target.CompanyId, UserId = user, Permission = permission, Value = text });
                    break;
                default:
                    Change(db, await db.Set<CompanyPermissionRow>().FindAsync([target.CompanyId, permission], cancellationToken), value,
                        (row, text) => row.Value = text,
                        text => new() { CompanyId = target.CompanyId, Permission = permission, Value = text });
                    break;
            }
        }

        return await db.SaveChangesAsync(cancellationToken); // one transaction, so all or nothing
    });

    private static void Change<TRow>(DbContext db, TRow? row, string? value, Action<TRow, string> update, Func<string, TRow> create) where TRow : class
    {
        if (value is null)
        {
            if (row is not null)
                db.Remove(row);
        }
        else if (row is null)
        {
            db.Add(create(value));
        }
        else
        {
            update(row, value);
        }
    }

    private async Task<T> WithContextAsync<T>(Func<TContext, Task<T>> work)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<TContext>();
        if (db.Model.FindEntityType(typeof(CompanyPermissionRow)) is null)
            throw new PermissionException($"{typeof(TContext).Name} has no permission tables. Call modelBuilder.ApplyPermissions() in its OnModelCreating, then add a migration.");
        return await work(db);
    }
}
