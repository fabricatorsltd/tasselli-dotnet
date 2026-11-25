using Fabricators.Kernel.Events;

namespace Fabricators.Kernel.Primitives;

public interface IHasDomainEvents
{
    IReadOnlyCollection<IDomainEvent> DomainEvents { get; }
    void ClearDomainEvents();
    void AttachDomainEvent(IDomainEvent ev);
}
