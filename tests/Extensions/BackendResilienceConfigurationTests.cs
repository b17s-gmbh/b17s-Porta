using System.Net;

using b17s.Porta.Configuration;
using b17s.Porta.Extensions;
using b17s.Porta.Transformers;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;

using Polly;
using Polly.Retry;

namespace b17s.Porta.Tests.Extensions;

/// <summary>
/// Locks in that the per-endpoint <c>WithRetries(n)</c> budget is actually honored by the backend
/// resilience pipeline. The standard handler bakes a single <c>MaxRetryAttempts</c>, so without the
/// <c>ShouldHandle</c> gate installed by <see cref="PortaServiceExtensions.ConfigureBackendResilience"/>
/// every endpoint retried the global count regardless of its <c>WithRetries(n)</c> argument
/// (the budget carried on <see cref="BackendCaller.RetryBudgetOption"/> was ignored).
/// </summary>
public class BackendResilienceConfigurationTests
{
    private static HttpStandardResilienceOptions Configure(int ceiling)
    {
        var options = new HttpStandardResilienceOptions();
        PortaServiceExtensions.ConfigureBackendResilience(
            options,
            new PortaCoreOptions { MaxRetryAttempts = ceiling });
        return options;
    }

    private static async Task<bool> ShouldRetryAsync(
        HttpStandardResilienceOptions options,
        int attemptNumber,
        int? budget,
        Outcome<HttpResponseMessage> outcome,
        HttpMethod? method = null,
        bool retryNonIdempotent = false)
    {
        var context = ResilienceContextPool.Shared.Get(TestContext.Current.CancellationToken);
        try
        {
            var request = new HttpRequestMessage(method ?? HttpMethod.Get, "https://backend.test");
            if (retryNonIdempotent)
            {
                request.Options.Set(BackendCaller.RetryNonIdempotentOption, true);
            }
            if (budget.HasValue)
            {
                request.Options.Set(BackendCaller.RetryBudgetOption, budget.Value);
            }
            // The HttpClient resilience handler snapshots the outbound request onto the context;
            // replicate that here so the gate can read the budget the same way it does in production.
            context.SetRequestMessage(request);

            var args = new RetryPredicateArguments<HttpResponseMessage>(context, outcome, attemptNumber);
            return await options.Retry.ShouldHandle(args);
        }
        finally
        {
            ResilienceContextPool.Shared.Return(context);
        }
    }

    private static Outcome<HttpResponseMessage> Transient()
        => Outcome.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

    [Theory]
    // budget of 1 retry: retry the first failure (attempt 0), stop before the second.
    [InlineData(1, 0, true)]
    [InlineData(1, 1, false)]
    // budget of 3 retries: keep going through attempt 2, stop at attempt 3.
    [InlineData(3, 0, true)]
    [InlineData(3, 2, true)]
    [InlineData(3, 3, false)]
    // budget of 0: no retries at all.
    [InlineData(0, 0, false)]
    public async Task PerEndpointBudget_GatesRetries_WithinCeiling(int budget, int attemptNumber, bool expected)
    {
        // Ceiling well above the budget so the budget - not the ceiling - is what stops retries.
        var options = Configure(ceiling: 10);

        var shouldRetry = await ShouldRetryAsync(options, attemptNumber, budget, Transient());

        Assert.Equal(expected, shouldRetry);
    }

    [Theory]
    [InlineData("GET", true)]
    [InlineData("HEAD", true)]
    [InlineData("OPTIONS", true)]
    [InlineData("PUT", true)]
    [InlineData("DELETE", true)]
    [InlineData("POST", false)]
    [InlineData("PATCH", false)]
    [InlineData("PURGE", false)]
    public async Task OnlyIdempotentMethodsAreRetried_ByDefault(string method, bool expected)
    {
        // A timeout or 5xx does not say whether the backend performed the request; repeating a
        // POST/PATCH can execute the write twice.
        var options = Configure(ceiling: 10);

        var shouldRetry = await ShouldRetryAsync(options, attemptNumber: 0, budget: 3, Transient(), new HttpMethod(method));

        Assert.Equal(expected, shouldRetry);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PATCH")]
    public async Task NonIdempotentMethods_AreRetried_WhenTheEndpointOptedIn(string method)
    {
        var options = Configure(ceiling: 10);

        Assert.True(await ShouldRetryAsync(
            options, attemptNumber: 0, budget: 3, Transient(), new HttpMethod(method), retryNonIdempotent: true));
        // The opt-in does not lift the budget.
        Assert.False(await ShouldRetryAsync(
            options, attemptNumber: 3, budget: 3, Transient(), new HttpMethod(method), retryNonIdempotent: true));
    }

    [Fact]
    public async Task NonIdempotentMethod_IsNotRetried_OnExceptionOutcomesEither()
    {
        var options = Configure(ceiling: 10);
        var transientException = Outcome.FromException<HttpResponseMessage>(
            new HttpRequestException("connection reset"));

        Assert.False(await ShouldRetryAsync(options, attemptNumber: 0, budget: 3, transientException, HttpMethod.Post));
    }

    [Fact]
    public async Task DistinctBudgets_ProduceDistinctRetryDecisions()
    {
        // Regression for the reported bug: WithRetries(1) and WithRetries(3) must NOT behave the same.
        var options = Configure(ceiling: 10);

        // At attempt index 1 (deciding the 2nd retry): budget 1 is spent, budget 3 still has room.
        Assert.False(await ShouldRetryAsync(options, attemptNumber: 1, budget: 1, Transient()));
        Assert.True(await ShouldRetryAsync(options, attemptNumber: 1, budget: 3, Transient()));
    }

    [Fact]
    public async Task BudgetAboveCeiling_IsClampedByMaxRetryAttempts()
    {
        // Ceiling 3, endpoint asks for 10. The clamp to the ceiling is enforced by the pipeline's own
        // MaxRetryAttempts (Polly stops invoking ShouldHandle once it is reached), so the effective
        // retry count is min(budget, ceiling) = 3. The gate itself only enforces the lower bound, so
        // while attempts remain below the ceiling it keeps deferring to the transient predicate.
        var options = Configure(ceiling: 3);

        Assert.Equal(3, options.Retry.MaxRetryAttempts);
        Assert.True(await ShouldRetryAsync(options, attemptNumber: 2, budget: 10, Transient()));
    }

    [Fact]
    public async Task MissingBudget_FallsBackToCeiling()
    {
        // Non-Porta callers sharing the client carry no budget; they get the app-wide ceiling.
        var options = Configure(ceiling: 2);

        Assert.True(await ShouldRetryAsync(options, attemptNumber: 1, budget: null, Transient()));
        Assert.False(await ShouldRetryAsync(options, attemptNumber: 2, budget: null, Transient()));
    }

    [Fact]
    public async Task BudgetIsHonoredOnExceptionOutcomes()
    {
        // Exception outcomes carry no response, so the budget must come from the resilience context.
        var options = Configure(ceiling: 10);
        var transientException = Outcome.FromException<HttpResponseMessage>(
            new HttpRequestException("connection reset"));

        Assert.True(await ShouldRetryAsync(options, attemptNumber: 0, budget: 2, transientException));
        Assert.False(await ShouldRetryAsync(options, attemptNumber: 2, budget: 2, transientException));
    }

    [Fact]
    public async Task ZeroCeiling_DisablesRetries_AndKeepsOptionsValid()
    {
        // PortaCore:MaxRetryAttempts=0 means "no retries app-wide, even for
        // WithRetries endpoints". Polly rejects MaxRetryAttempts=0 ([Range(1, ...)])
        // when the pipeline is built, so the ceiling cannot be copied through
        // verbatim - the opt-out is modelled as a never-retry predicate instead.
        var options = Configure(ceiling: 0);

        Assert.True(options.Retry.MaxRetryAttempts > 0);
        Assert.False(await ShouldRetryAsync(options, attemptNumber: 0, budget: null, Transient()));
        // A per-endpoint WithRetries(n) budget must not punch through the disabled ceiling.
        Assert.False(await ShouldRetryAsync(options, attemptNumber: 0, budget: 5, Transient()));
    }

    [Fact]
    public async Task ZeroCeiling_PipelineBuilds_AndSendsExactlyOnce()
    {
        // End-to-end repro: pipeline options are validated when the pipeline is
        // built on the first request, which is where MaxRetryAttempts=0 used to
        // throw OptionsValidationException.
        var handler = new CountingFailureHandler();
        var services = new ServiceCollection();
        services.AddHttpClient("backend-resilience-test")
            .ConfigurePrimaryHttpMessageHandler(() => handler)
            .AddStandardResilienceHandler()
            .Configure(options => PortaServiceExtensions.ConfigureBackendResilience(
                options,
                new PortaCoreOptions { MaxRetryAttempts = 0 }));

        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IHttpClientFactory>()
            .CreateClient("backend-resilience-test");

        using var response = await client.GetAsync(
            new Uri("https://backend.test/resource"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1, handler.Attempts);
    }

    private sealed class CountingFailureHandler : HttpMessageHandler
    {
        public int Attempts;

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Attempts);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }
    }

    [Fact]
    public async Task NonTransientOutcome_IsNotRetried_EvenWithBudget()
    {
        // A successful response is not transient: the gate must defer to the standard predicate and
        // not retry just because budget remains.
        var options = Configure(ceiling: 10);
        var success = Outcome.FromResult(new HttpResponseMessage(HttpStatusCode.OK));

        Assert.False(await ShouldRetryAsync(options, attemptNumber: 0, budget: 5, success));
    }
}
