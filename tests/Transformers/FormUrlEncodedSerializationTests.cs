using System.Globalization;
using System.Net;

using b17s.Porta.Configuration;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// <see cref="ContentType.FormUrlEncoded"/> request bodies: the body types a caller naturally
/// reaches for (a dictionary, a pre-encoded string) must work, and what is sent must not depend
/// on the culture of the host.
/// </summary>
public sealed class FormUrlEncodedSerializationTests
{
    private static string Serialize(object body) =>
        new ContentSerializer().Serialize(body, body.GetType(), ContentType.FormUrlEncoded);

    [Fact]
    public void Dictionary_IsSentEntryByEntry_KeysAsGiven()
    {
        var body = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["Scope"] = "read write",
            ["a&b"] = "c=d",
        };

        Assert.Equal("grant_type=client_credentials&Scope=read%20write&a%26b=c%3Dd", Serialize(body));
    }

    [Fact]
    public void KeyValuePairSequence_IsSentEntryByEntry_RepeatedKeysKept()
    {
        var body = new List<KeyValuePair<string, string>>
        {
            new("tag", "a"),
            new("tag", "b"),
        };

        Assert.Equal("tag=a&tag=b", Serialize(body));
    }

    [Fact]
    public void KeyValuePairSequence_NullKey_IsAnEmptyName()
    {
        var body = new List<KeyValuePair<string, string>> { new(null!, "x"), new("a", "b") };

        Assert.Equal("=x&a=b", Serialize(body));
    }

    [Fact]
    public void DatesUnderEnUs_AreNoLongerSentInTheHostsFormat()
    {
        // en-US formats numbers like the invariant culture, but not dates: "9/2/2026 1:05:00 PM"
        // before, ISO 8601 round-trip now.
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");

            Assert.Equal(
                "price=1.5&at=2026-09-02T13%3A05%3A00.0000000",
                Serialize(new { Price = 1.5m, At = new DateTime(2026, 9, 2, 13, 5, 0, DateTimeKind.Unspecified) }));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void DictionaryWithObjectValues_FormatsValues_AndLeavesNullsOut()
    {
        var body = new Dictionary<string, object?>
        {
            ["count"] = 3,
            ["missing"] = null,
            ["ids"] = new[] { 1, 2 },
        };

        Assert.Equal("count=3&ids=1&ids=2", Serialize(body));
    }

    [Fact]
    public void String_IsSentUnchanged()
        => Assert.Equal("a=1&b=x%20y", Serialize("a=1&b=x%20y"));

    [Fact]
    public void Object_SkipsIndexers_AndStillSendsItsProperties()
    {
        Assert.Equal("name=ada", Serialize(new WithIndexer { Name = "ada" }));
    }

    [Fact]
    public void Object_CollectionProperty_IsOneFieldPerElement()
    {
        var body = new { Name = "ada", Tags = new[] { "x", "y z" }, Empty = Array.Empty<string>() };

        Assert.Equal("name=ada&tags=x&tags=y%20z", Serialize(body));
    }

    [Fact]
    public void NumbersAndDates_AreFormattedWithTheInvariantCulture()
    {
        var body = new
        {
            Price = 1.5m,
            Ratio = 0.25,
            At = new DateTime(2026, 9, 2, 13, 5, 0, DateTimeKind.Unspecified),
        };

        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");

            // Under de-DE this used to be "price=1%2C5&ratio=0%2C25&at=02.09.2026%2013%3A05%3A00".
            Assert.Equal("price=1.5&ratio=0.25&at=2026-09-02T13%3A05%3A00.0000000", Serialize(body));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public void DatesAndTimes_AreSentAsIso8601RoundTrip_WithKindOffsetAndFractions()
    {
        // The invariant default is month-first, drops kind and offset, and cuts the fraction: a
        // day-first backend read 3 April for 4 March, an ISO 8601 one rejected the field.
        var body = new
        {
            Utc = new DateTime(2026, 3, 4, 0, 0, 0, 500, DateTimeKind.Utc),
            Offset = new DateTimeOffset(2026, 3, 4, 8, 30, 0, TimeSpan.FromHours(2)),
            Day = new DateOnly(2026, 3, 4),
            Time = new TimeOnly(8, 30, 15),
        };

        Assert.Equal(
            "utc=2026-03-04T00%3A00%3A00.5000000Z"
            + "&offset=2026-03-04T08%3A30%3A00.0000000%2B02%3A00"
            + "&day=2026-03-04"
            + "&time=08%3A30%3A15.0000000",
            Serialize(body));
    }

    [Fact]
    public void PlainObject_UnderTheInvariantCulture_IsSentAsBefore()
    {
        // Pins the output for hosts whose culture already was the invariant one: nothing changes.
        var body = new { Name = "ada", Count = 7, Active = true, Price = 1.5m, Skipped = (string?)null };

        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;

            Assert.Equal("name=ada&count=7&active=True&price=1.5", Serialize(body));
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public async Task BackendCall_WithADictionaryBody_ReachesTheBackend()
    {
        // The serializer runs outside the caller's error handling: before, this call ended in a
        // TargetParameterCountException - a 500 on the endpoint - and no request was sent.
        var handler = new CaptureHandler();
        var registry = new BackendAuthHandlerRegistry();
        registry.Register(new NoneAuthHandler());
        var caller = new BackendCaller(
            new SingleHandlerHttpClientFactory(handler),
            registry,
            new ContentSerializer(),
            metrics: null,
            logger: NullLogger<BackendCaller>.Instance,
            coreOptions: Options.Create(new PortaCoreOptions()));

        var request = new BackendRequest
        {
            Method = "POST",
            Url = "https://backend.test/token",
            RequestContentType = ContentType.FormUrlEncoded,
        };
        var result = await caller.CallAsync<Dictionary<string, string>, Dictionary<string, string>>(
            request,
            new Dictionary<string, string> { ["grant_type"] = "client_credentials" },
            TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, result.Error);
        Assert.Equal("grant_type=client_credentials", handler.Body);
        Assert.Equal(ContentTypes.FormUrlEncoded, handler.MediaType);
    }

    private sealed class WithIndexer
    {
        public string Name { get; init; } = "";

        public string this[int index] => Name[index].ToString();
    }

    private sealed class SingleHandlerHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class CaptureHandler : HttpMessageHandler
    {
        public string? Body { get; private set; }
        public string? MediaType { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            MediaType = request.Content.Headers.ContentType?.MediaType;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json"),
            };
        }
    }
}
