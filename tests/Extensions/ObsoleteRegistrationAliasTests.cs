using System.Reflection;

using b17s.Porta.Extensions;
using b17s.Porta.Services;

using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace b17s.Porta.Tests.Extensions;

/// <summary>
/// The pre-0.7 registration names stay as <see cref="ObsoleteAttribute"/> forwarders until 1.0.
/// Guards that every unprefixed <c>Add*</c> extension on <see cref="IServiceCollection"/> is such
/// a forwarder with a prefixed counterpart of the same shape.
/// </summary>
public class ObsoleteRegistrationAliasTests
{
    public static TheoryData<string> AliasNames() =>
    [
        "AddOidcEndpoints",
        "AddReferenceTokenAuthentication",
        "AddReferenceTokenService",
        "AddTransformer",
        "AddTransformerTypes",
        "AddRawForwardTransformer",
    ];

    private static IEnumerable<MethodInfo> ServiceCollectionExtensions() =>
        typeof(AuthenticationServiceExtensions).Assembly.GetExportedTypes()
            .Where(t => t.IsAbstract && t.IsSealed)
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Static))
            .Where(m => m.GetParameters().FirstOrDefault()?.ParameterType == typeof(IServiceCollection));

    [Theory]
    [MemberData(nameof(AliasNames))]
    public void Alias_IsObsolete_AndHasAPrefixedCounterpartPerOverload(string alias)
    {
        var aliases = ServiceCollectionExtensions().Where(m => m.Name == alias).ToList();
        var replacements = ServiceCollectionExtensions().Where(m => m.Name == "AddPorta" + alias[3..]).ToList();

        Assert.NotEmpty(aliases);
        Assert.Equal(aliases.Count, replacements.Count);
        Assert.All(aliases, m =>
            Assert.Contains("AddPorta" + alias[3..], m.GetCustomAttribute<ObsoleteAttribute>()!.Message));
    }

    [Fact]
    public void EveryServiceCollectionExtension_IsPrefixedOrObsolete()
    {
        var unprefixed = ServiceCollectionExtensions()
            .Where(m => m.Name.StartsWith("Add", StringComparison.Ordinal)
                && !m.Name.StartsWith("AddPorta", StringComparison.Ordinal)
                && m.GetCustomAttribute<ObsoleteAttribute>() is null)
            .Select(m => m.Name)
            .Distinct();

        Assert.Empty(unprefixed);
    }

#pragma warning disable CS0618 // exercising the obsolete aliases is the point
    [Fact]
    public void Aliases_RegisterTheSameServicesAsTheirReplacements()
    {
        static string[] Shape(Action<IServiceCollection> register)
        {
            var services = new ServiceCollection();
            register(services);
            return [.. services.Select(d => $"{d.ServiceType.FullName}:{d.Lifetime}").Order()];
        }

        Assert.Equal(Shape(s => s.AddPortaOidcEndpoints()), Shape(s => s.AddOidcEndpoints()));
        Assert.Equal(Shape(s => s.AddPortaReferenceTokenService()), Shape(s => s.AddReferenceTokenService()));
        Assert.Equal(
            Shape(s => s.AddPortaReferenceTokenAuthentication(_ => { })),
            Shape(s => s.AddReferenceTokenAuthentication(_ => { })));
        Assert.Equal(
            Shape(s => s.AddPortaTransformerTypes(typeof(Probe))),
            Shape(s => s.AddTransformerTypes(typeof(Probe))));
        Assert.Equal(Shape(s => s.AddPortaTransformer<Probe>()), Shape(s => s.AddTransformer<Probe>()));
    }
#pragma warning restore CS0618

    private sealed class Probe : b17s.Porta.Transformers.ITransformer<string>
    {
        public Task<string> TransformAsync(b17s.Porta.Transformers.TransformerContext context)
            => Task.FromResult("ok");
    }
}
