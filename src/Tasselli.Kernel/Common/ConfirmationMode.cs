namespace Tasselli.Kernel.Common;

[Obsolete(
    "Use ActionConfirmationRequiredError and RequireTasselliActionConfirmation. Removed in 0.36.0."
)]
public enum ConfirmationMode
{
    Simple = 0,
    Password = 1,
}
