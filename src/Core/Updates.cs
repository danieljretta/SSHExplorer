using System.Net;
using System.Text.Json;

namespace SSHExplorer.Core;

/// <summary>Asks GitHub for the newest release. Only ever run when the user asks.</summary>
public static class Updates
{
    const string Releases = "https://github.com/danieljretta/SSHExplorer/releases";
    const string Latest = "https://api.github.com/repos/danieljretta/SSHExplorer/releases/latest";

    public sealed record Result(string Text, string? Page);

    /// <summary>Reads GitHub's answer. The page is only offered if it is one of this project's releases.</summary>
    public static Result Read(string json, Version mine)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var tag = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
        if (tag == null || !Version.TryParse(tag.TrimStart('v', 'V').Split('-', '+')[0], out var newest))
            return new Result("Could not read the latest release.", null);
        if (newest <= mine) return new Result("You have the latest version.", null);
        var page = root.TryGetProperty("html_url", out var u) ? u.GetString() : null;
        return new Result($"Version {newest} is available.",
            page != null && page.StartsWith(Releases + "/", StringComparison.Ordinal) ? page : Releases);
    }

    /// <param name="url">Only tests give this: a stand-in for GitHub.</param>
    public static Result Check(Version mine, string? url = null)
    {
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
#pragma warning disable SYSLIB0014 // the simplest client on .NET Framework
            var request = (HttpWebRequest)WebRequest.Create(url ?? Latest);
#pragma warning restore SYSLIB0014
            request.UserAgent = "SSHExplorer";
            request.Accept = "application/vnd.github+json";
            request.Timeout = 15000;
            using var response = request.GetResponse();
            using var reader = new StreamReader(response.GetResponseStream());
            return Read(reader.ReadToEnd(), mine);
        }
        catch (WebException e) when (e.Response is HttpWebResponse { StatusCode: HttpStatusCode.NotFound })
        {
            return new Result("No releases have been published yet.", null);
        }
        catch (WebException e) when (e.Response is HttpWebResponse { StatusCode: HttpStatusCode.Forbidden or (HttpStatusCode)429 })
        {
            return new Result("GitHub is limiting requests from this network. Try again later.", null);
        }
        catch (Exception e) when (e is WebException or IOException or JsonException or InvalidOperationException)
        {
            return new Result("Could not check: " + e.Message, null);
        }
    }
}
