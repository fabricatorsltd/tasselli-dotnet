using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

// A Data Protection key store that can be unreachable.
internal sealed class WebhookKeyStore : IXmlRepository
{
    private readonly List<XElement> _elements = [];

    public bool Down { get; set; }

    // A protector with no key in memory yet, as on a new node.
    public DataProtectionSecretProtector Protector()
    {
        var services = new ServiceCollection();
        services.AddDataProtection().SetApplicationName("webhook-tests");
        services.Configure<KeyManagementOptions>(options =>
            options.XmlRepository = this
        );
        return new(
            services
                .BuildServiceProvider()
                .GetRequiredService<IDataProtectionProvider>()
        );
    }

    public IReadOnlyCollection<XElement> GetAllElements() =>
        Down ? throw new TransientDbException() : [.. _elements];

    public void StoreElement(XElement element, string friendlyName) =>
        _elements.Add(element);
}
