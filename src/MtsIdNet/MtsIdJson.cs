using System.Text.Json;
using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>Shared JSON options for the SDK: ignore nulls when writing, explicit property names on models.</summary>
internal static class MtsIdJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = true
    };
}
