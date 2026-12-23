using Microsoft.Agents.AI;
using SentinelOps.Skills;
using Xunit;

namespace SentinelOps.Skills.Tests;

public sealed class SkillsTests
{
    private static string ResolveSkillsDirectory()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "skills");
            if (Directory.Exists(candidate) &&
                Directory.Exists(Path.Combine(candidate, "deploy-regression-rollback")))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate SentinelOps skills/ directory.");
    }

    [Fact]
    public async Task LoadsAllSixVersionedSkillPlaybooksWithFrontmatter()
    {
        var skillsDir = ResolveSkillsDirectory();
        var skills = await SentinelOpsSkillsFactory.LoadFileSkillsAsync(skillsDir);

        Assert.Equal(6, skills.Count);
        foreach (var expected in SentinelOpsSkillsFactory.RequiredPlaybooks)
        {
            var match = Assert.Single(skills, s => string.Equals(s.Frontmatter.Name, expected, StringComparison.Ordinal));
            Assert.False(string.IsNullOrWhiteSpace(match.Frontmatter.Description));
            Assert.NotNull(match.Frontmatter.Metadata);
            Assert.True(match.Frontmatter.Metadata.ContainsKey("version"), $"Skill '{expected}' missing metadata.version");
            Assert.False(string.IsNullOrWhiteSpace(match.Frontmatter.Metadata["version"]?.ToString()));
        }
    }

    [Fact]
    public async Task IsolationKeySelectorScopesByTenantRoleAndAgent()
    {
        var selectorA = SentinelOpsSkillsFactory.BuildIsolationKeySelector(
            (_, _) => ValueTask.FromResult(new SkillIsolationContext("Tenant-Alpha", "Admin", "a2a-remediation")));
        var selectorB = SentinelOpsSkillsFactory.BuildIsolationKeySelector(
            (_, _) => ValueTask.FromResult(new SkillIsolationContext("Tenant-Beta", "Viewer", "a2a-diagnostics")));

        var ctx = new AgentSkillsSourceContext(agent: new SentinelOpsSkillsFactory.CatalogDiscoveryAgent(), session: null);
        var keyA = await selectorA(ctx, CancellationToken.None);
        var keyB = await selectorB(ctx, CancellationToken.None);

        Assert.Equal("tenant:tenant-alpha|role:admin|agent:a2a-remediation", keyA);
        Assert.Equal("tenant:tenant-beta|role:viewer|agent:a2a-diagnostics", keyB);
        Assert.NotEqual(keyA, keyB);
    }

    [Fact]
    public void BuildProviderWithDisableCachingSucceeds()
    {
        var provider = SentinelOpsSkillsFactory.BuildProvider(new SentinelOpsSkillsOptions(ResolveSkillsDirectory()));
        Assert.NotNull(provider);
    }
}
