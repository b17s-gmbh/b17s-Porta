using System.IO;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Serialization;

namespace b17s.Porta.Transformers;

/// <summary>
/// Supported content types for backend communication.
/// </summary>
public enum ContentType
{
    /// <summary>
    /// JSON content type (application/json). Default.
    /// </summary>
    Json,

    /// <summary>
    /// XML content type (application/xml).
    /// </summary>
    Xml,

    /// <summary>
    /// Form URL encoded content type (application/x-www-form-urlencoded).
    /// Request bodies only. The body may be an object (one field per public property, name
    /// camel-cased), a dictionary or other sequence of string-keyed pairs (keys sent as given),
    /// or a <see cref="string"/> that is already form-encoded (sent unchanged). Null values are
    /// left out, a collection value becomes one field per element, and numbers and dates are
    /// formatted with the invariant culture.
    /// </summary>
    FormUrlEncoded
}

/// <summary>
/// Helper class for content type string conversions.
/// </summary>
public static class ContentTypes
{
    /// <summary>
    /// The JSON media type: <c>application/json</c>.
    /// </summary>
    public const string Json = "application/json";

    /// <summary>
    /// The XML media type: <c>application/xml</c>.
    /// </summary>
    public const string Xml = "application/xml";

    /// <summary>
    /// The legacy text XML media type: <c>text/xml</c>. Treated equivalently to <see cref="Xml"/>.
    /// </summary>
    public const string TextXml = "text/xml";

    /// <summary>
    /// The form URL-encoded media type: <c>application/x-www-form-urlencoded</c>.
    /// </summary>
    public const string FormUrlEncoded = "application/x-www-form-urlencoded";

    /// <summary>
    /// Gets the content type string from the enum value.
    /// </summary>
    public static string ToMediaType(this ContentType contentType) => contentType switch
    {
        ContentType.Json => Json,
        ContentType.Xml => Xml,
        ContentType.FormUrlEncoded => FormUrlEncoded,
        _ => Json
    };

    /// <summary>
    /// Parses a media type string to a ContentType enum.
    /// </summary>
    public static ContentType FromMediaType(string? mediaType)
    {
        if (string.IsNullOrEmpty(mediaType))
            return ContentType.Json;

        // Handle content type with charset (e.g., "application/json; charset=utf-8")
        var baseType = mediaType.Split(';')[0].Trim().ToLowerInvariant();

        return baseType switch
        {
            Json or "application/json" => ContentType.Json,
            Xml or TextXml or "application/xml" or "text/xml" => ContentType.Xml,
            FormUrlEncoded or "application/x-www-form-urlencoded" => ContentType.FormUrlEncoded,
            _ => ContentType.Json
        };
    }
}

/// <summary>
/// Service for serializing and deserializing content based on content type.
/// </summary>
public interface IContentSerializer
{
    /// <summary>
    /// Serializes an object to a string using the specified content type.
    /// </summary>
    string Serialize<T>(T value, ContentType contentType);

    /// <summary>
    /// Serializes an object to a string using the specified content type.
    /// </summary>
    string Serialize(object value, Type type, ContentType contentType);

    /// <summary>
    /// Deserializes a string to an object using the specified content type.
    /// </summary>
    T? Deserialize<T>(string content, ContentType contentType);

    /// <summary>
    /// Deserializes a string to an object using the specified content type.
    /// </summary>
    object? Deserialize(string content, Type type, ContentType contentType);
}

/// <summary>
/// Default implementation of content serialization supporting JSON and XML.
/// </summary>
internal sealed class ContentSerializer : IContentSerializer
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private static readonly XmlWriterSettings XmlWriterSettings = new()
    {
        Encoding = Encoding.UTF8,
        Indent = false,
        OmitXmlDeclaration = true
    };

    // Modern .NET defaults already disable DTD processing and external resolution, but pin
    // them explicitly: this file deserializes XML from untrusted backend responses, and a
    // future framework default change must not silently re-enable XXE. The entity-expansion
    // cap is pinned to the framework default of 10M characters (0 would mean *unlimited*).
    // No document-size cap is set: response bodies are already capped before they reach
    // the reader.
    private static readonly XmlReaderSettings XmlReaderSettings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersFromEntities = 10_000_000
    };

    /// <inheritdoc/>
    public string Serialize<T>(T value, ContentType contentType) => Serialize(value!, typeof(T), contentType);

    /// <inheritdoc/>
    public string Serialize(object value, Type type, ContentType contentType)
    {
        return contentType switch
        {
            ContentType.Json => JsonSerializer.Serialize(value, type, JsonOptions),
            ContentType.Xml => SerializeXml(value, type),
            ContentType.FormUrlEncoded => SerializeFormUrlEncoded(value, type),
            _ => JsonSerializer.Serialize(value, type, JsonOptions)
        };
    }

    /// <inheritdoc/>
    public T? Deserialize<T>(string content, ContentType contentType) => (T?)Deserialize(content, typeof(T), contentType);

    /// <inheritdoc/>
    public object? Deserialize(string content, Type type, ContentType contentType)
    {
        if (string.IsNullOrWhiteSpace(content))
            return null;

        return contentType switch
        {
            ContentType.Json => JsonSerializer.Deserialize(content, type, JsonOptions),
            ContentType.Xml => DeserializeXml(content, type),
            ContentType.FormUrlEncoded => throw new NotSupportedException(
                "Form URL encoded deserialization is not supported. Use ASP.NET Core model binding instead."),
            _ => JsonSerializer.Deserialize(content, type, JsonOptions)
        };
    }

    private static string SerializeXml(object value, Type type)
    {
        var serializer = new XmlSerializer(type);
        using var stringWriter = new StringWriter();
        using var xmlWriter = XmlWriter.Create(stringWriter, XmlWriterSettings);

        // Create empty namespaces to produce cleaner XML
        var namespaces = new XmlSerializerNamespaces();
        namespaces.Add(string.Empty, string.Empty);

        serializer.Serialize(xmlWriter, value, namespaces);
        return stringWriter.ToString();
    }

    private static object? DeserializeXml(string content, Type type)
    {
        var serializer = new XmlSerializer(type);
        using var stringReader = new StringReader(content);
        using var xmlReader = XmlReader.Create(stringReader, XmlReaderSettings);
        return serializer.Deserialize(xmlReader);
    }

    private static string SerializeFormUrlEncoded(object value, Type type)
    {
        // A string is a form body the caller encoded already. Its properties are no fields:
        // 'Chars' is an indexer and 'Length' a number nobody meant to send.
        if (value is string preEncoded)
        {
            return preEncoded;
        }

        var pairs = new List<string>();

        // Dictionaries and other sequences of string-keyed pairs (the shape FormUrlEncodedContent
        // takes): each entry is a field, under the key exactly as given - a key is data, not a
        // .NET member name, so it is not camel-cased.
        if (value is System.Collections.IDictionary dictionary)
        {
            foreach (System.Collections.DictionaryEntry entry in dictionary)
            {
                AppendFormField(pairs, FormatFormValue(entry.Key), entry.Value);
            }
        }
        else if (value is System.Collections.IEnumerable entries && IsStringKeyedPairSequence(value.GetType()))
        {
            foreach (var entry in entries)
            {
                var entryType = entry.GetType();
                AppendFormField(
                    pairs,
                    // A null key is sent as an empty name, as FormUrlEncodedContent does.
                    entryType.GetProperty("Key")!.GetValue(entry) as string ?? string.Empty,
                    entryType.GetProperty("Value")!.GetValue(entry));
            }
        }
        else
        {
            foreach (var prop in type.GetProperties())
            {
                // An indexer has no value without an argument (GetValue throws), a write-only
                // property none at all.
                if (!prop.CanRead || prop.GetIndexParameters().Length > 0)
                {
                    continue;
                }

                AppendFormField(pairs, ToCamelCase(prop.Name), prop.GetValue(value));
            }
        }

        return string.Join("&", pairs);
    }

    private static bool IsStringKeyedPairSequence(Type type) =>
        type.GetInterfaces().Any(i =>
            i.IsGenericType
            && i.GetGenericTypeDefinition() == typeof(IEnumerable<>)
            && i.GetGenericArguments()[0] is { IsGenericType: true } element
            && element.GetGenericTypeDefinition() == typeof(KeyValuePair<,>)
            && element.GetGenericArguments()[0] == typeof(string));

    private static void AppendFormField(List<string> pairs, string name, object? fieldValue)
    {
        // Null means "not set", as for a null property: the field is left out.
        if (fieldValue is null)
        {
            return;
        }

        // A collection is sent as one field per element under the same name - the form
        // convention for multiple values. ToString() on it would send its type name.
        if (fieldValue is System.Collections.IEnumerable elements and not string)
        {
            foreach (var element in elements)
            {
                if (element is not null)
                {
                    pairs.Add($"{Uri.EscapeDataString(name)}={Uri.EscapeDataString(FormatFormValue(element))}");
                }
            }

            return;
        }

        pairs.Add($"{Uri.EscapeDataString(name)}={Uri.EscapeDataString(FormatFormValue(fieldValue))}");
    }

    // Invariant culture: what the backend receives must not depend on the culture the BFF's
    // host happens to run under (a decimal 1.5 was sent as "1,5" on a de-DE server). Dates and
    // times as ISO 8601 round-trip: the invariant default is US month-first, drops the offset
    // and kind, and cuts sub-second precision.
    private static string FormatFormValue(object fieldValue) => fieldValue switch
    {
        DateTime or DateTimeOffset or DateOnly or TimeOnly =>
            ((IFormattable)fieldValue).ToString("O", System.Globalization.CultureInfo.InvariantCulture),
        IFormattable formattable => formattable.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
        _ => fieldValue.ToString() ?? string.Empty,
    };

    private static string ToCamelCase(string name)
    {
        if (string.IsNullOrEmpty(name))
            return name;
        if (name.Length == 1)
            return name.ToLowerInvariant();
        return char.ToLowerInvariant(name[0]) + name[1..];
    }
}
