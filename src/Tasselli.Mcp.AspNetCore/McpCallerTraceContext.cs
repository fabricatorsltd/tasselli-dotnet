using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Http;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;

namespace Tasselli.Mcp.AspNetCore;

// The SDK continues the trace named in params._meta, read through
// DistributedContextPropagator.Current before any MCP filter runs. Unless the
// host trusts its callers, those fields leave the body first, so the SDK spans
// nest under tasselli.mcp.transport. The body is parsed as the SDK parses it,
// and rewritten only when a field was removed.
internal static class McpCallerTraceContext
{
    private static readonly JsonTypeInfo<JsonRpcMessage> MessageType =
        (JsonTypeInfo<JsonRpcMessage>)
            McpJsonUtilities.ProtocolOptions.GetTypeInfo(
                typeof(JsonRpcMessage)
            );

    private const string BufferLimitExceeded = "Buffer limit exceeded.";

    private static readonly string[] Fields =
    [
        "traceparent",
        "tracestate",
        "baggage",
        "Correlation-Context",
        "Request-Id",
    ];

    // False when the body outgrew maximum while it was buffered.
    public static async Task<bool> RemoveAsync(HttpContext context, int maximum)
    {
        HttpRequest request = context.Request;
        if (
            !HttpMethods.IsPost(request.Method) || !request.HasJsonContentType()
        )
        {
            return true;
        }
        // In memory up to the limit: the limit is checked first, so nothing
        // spills to a file.
        request.EnableBuffering(bufferThreshold: maximum, bufferLimit: maximum);
        JsonRpcMessage? message;
        try
        {
            message = await request.ReadFromJsonAsync(
                MessageType,
                context.RequestAborted
            );
        }
        catch (JsonException)
        {
            // The SDK reads the same bytes and answers the error itself.
            message = null;
        }
        catch (IOException ex)
            when (!context.RequestAborted.IsCancellationRequested
                && ex.Message == BufferLimitExceeded
            )
        {
            // FileBufferingReadStream, on a server that does not enforce
            // the request body size itself.
            return false;
        }
        JsonNode? parameters = message switch
        {
            JsonRpcRequest x => x.Params,
            JsonRpcNotification x => x.Params,
            _ => null,
        };
        bool removed = false;
        if (
            parameters is JsonObject values
            && values["_meta"] is JsonObject meta
        )
        {
            foreach (
                string field in Fields.Concat(
                    DistributedContextPropagator.Current.Fields ?? []
                )
            )
            {
                removed |= meta.Remove(field);
            }
        }
        if (!removed)
        {
            request.Body.Position = 0;
            return true;
        }
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(
            message!,
            MessageType
        );
        var stream = new MemoryStream(body, writable: false);
        context.Response.RegisterForDispose(stream);
        request.Body = stream;
        request.ContentLength = body.Length;
        request.ContentType = "application/json";
        return true;
    }
}
