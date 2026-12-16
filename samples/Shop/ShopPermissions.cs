using PutridParrot.Permissions;

namespace Shop;

// In a real app with desktop or mobile clients, these would be in a class library that the server and clients share.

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
        .Describe("Save an attachment")
        .NeedsRead(Document)
        .NeedsWrite(Attachments);
}

public static class InvoicePermissions
{
    public static readonly AccessPermission Invoice = Permission.Access("invoice").Describe("Invoices").Default(Access.Read)
        .LimitWhen<Invoice>(invoice => invoice.IsPaid, Access.Read, "Paid invoices can't be edited");

    public static readonly PermissionTask Edit = PermissionTask.Define("invoice.edit").Describe("Edit an invoice").NeedsWrite(Invoice);
}

public static class AdminPermissions
{
    public static readonly ActionPermission Manage = Permission.Action("permissions.manage").Describe("See and change permissions");
}
