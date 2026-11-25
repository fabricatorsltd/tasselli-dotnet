using Tasselli.Kernel.Events;

namespace Tasselli.Kernel.Primitives;

public interface IHasDomainEvents
{
    IReadOnlyCollection<IDomainEvent> DomainEvents { get; }
    void ClearDomainEvents();
    void AttachDomainEvent(IDomainEvent ev);
}
