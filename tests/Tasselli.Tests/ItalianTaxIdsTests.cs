using Fabricators.Kernel.Validation;
using Xunit;

namespace Fabricators.Foundation.Tests;

/// <summary>The codice fiscale shape and check character, and the partita IVA check digit.</summary>
public sealed class ItalianTaxIdsTests
{
    // Published codes (it.wikipedia "Codice fiscale", en.wikipedia "Italian fiscal code") plus a well-known sample.
    [Theory]
    [InlineData("MRTMTT91D08F205J", true)]
    [InlineData("MLLSNT82P65Z404U", true)]
    [InlineData("MRYWLM80A01H501H", true)]
    [InlineData("RSSMRA85T10A562S", true)]
    [InlineData("RSSMRA85T10A562T", false)]
    // Omocodia: the last digit of the town code replaced by its letter (2 -> N), with its own check character.
    [InlineData("RSSMRA85T10A56NH", true)]
    [InlineData("RSSMRA85T10A56NS", false)]
    [InlineData("rssmra85t10a562s", false)]
    [InlineData("RSSMRA85T10A562", false)]
    [InlineData("RSSMRA85T10A562S\n", false)]
    [InlineData("12345678903", false)]
    [InlineData(null, false)]
    public void Codice_fiscale_check_character(string? value, bool valid)
    {
        Assert.Equal(valid, ItalianTaxIds.IsValidCodiceFiscale(value));
    }

    [Theory]
    [InlineData("RSSMRA85T10A562S", true)]
    [InlineData("RSSMRA85T10A562T", true)]
    [InlineData("RSSMRA85T10A56NH", true)]
    [InlineData("RSSMRA85W10A562S", false)]
    [InlineData("RSSMRA85T10A562", false)]
    [InlineData("RSSMRA85T10A562SS", false)]
    [InlineData("RSSMRA85T10A562\n", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Codice_fiscale_shape(string? value, bool valid)
    {
        Assert.Equal(valid, ItalianTaxIds.HasCodiceFiscaleFormat(value));
    }

    [Fact]
    public void An_oversized_value_is_rejected_by_length()
    {
        string value = string.Concat(
            Enumerable.Repeat("RSSMRA85T10A562S", 10_000)
        );

        Assert.False(ItalianTaxIds.HasCodiceFiscaleFormat(value));
        Assert.False(ItalianTaxIds.IsValidCodiceFiscale(value));
        Assert.False(ItalianTaxIds.IsValidPartitaIva(new string('1', 100_000)));
    }

    [Theory]
    [InlineData("12345678903", true)]
    [InlineData("01234567897", true)]
    [InlineData("01100000346", true)]
    [InlineData("12345678904", false)]
    [InlineData("00000000000", false)]
    [InlineData("1234567890A", false)]
    [InlineData("1234567890", false)]
    [InlineData("IT12345678903", false)]
    [InlineData(
        "\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669\u0660\u0663",
        false
    )]
    [InlineData(null, false)]
    public void Partita_iva_check_digit(string? value, bool valid)
    {
        Assert.Equal(valid, ItalianTaxIds.IsValidPartitaIva(value));
    }
}
