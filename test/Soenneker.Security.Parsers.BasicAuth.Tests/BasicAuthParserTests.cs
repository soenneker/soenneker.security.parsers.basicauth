using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Soenneker.Tests.HostedUnit;
using System.Threading;

namespace Soenneker.Security.Parsers.BasicAuth.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public sealed class BasicAuthParserTests : HostedUnitTest
{
    public BasicAuthParserTests(Host host) : base(host)
    {
    }

    [Test]
    public async ValueTask Long_unicode_header_round_trips_through_the_pooled_path()
    {
        var context = new DefaultHttpContext();
        string expected = new string('x', 300) + ":é";
        string encoded = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("user:" + expected));
        context.Request.Headers.Authorization = "Basic " + encoded;

        bool parsed = BasicAuthParser.TryReadBasicCredentials(context, out var username, out var password, out var buffer);
        try
        {
            bool matches = parsed && username.SequenceEqual("user") && password.SequenceEqual(expected);
            await Assert.That(matches).IsTrue();
        }
        finally
        {
            BasicAuthParser.Clear(buffer);
        }
    }

    [Test]
    public async ValueTask Valid_credentials_are_returned_and_can_be_cleared(CancellationToken cancellationToken)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = "Basic dXNlcjpwYXNzd29yZA==";

        bool parsed = BasicAuthParser.TryReadBasicCredentials(context, out ReadOnlySpan<char> username, out ReadOnlySpan<char> password,
            out char[]? buffer);

        try
        {
            bool usernameMatches = username.SequenceEqual("user");
            bool passwordMatches = password.SequenceEqual("password");

            await Assert.That(parsed).IsTrue();
            await Assert.That(usernameMatches).IsTrue();
            await Assert.That(passwordMatches).IsTrue();
            await Assert.That(buffer).IsNotNull();
        }
        finally
        {
            BasicAuthParser.Clear(buffer);
        }
    }

    [Test]
    public async ValueTask Invalid_decoded_credentials_do_not_transfer_a_buffer(CancellationToken cancellationToken)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = "Basic bm8tY29sb24=";

        bool parsed = BasicAuthParser.TryReadBasicCredentials(context, out _, out _, out char[]? buffer);

        await Assert.That(parsed).IsFalse();
        await Assert.That(buffer).IsNull();
    }
}
