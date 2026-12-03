using System.Text.Json;
using System.Text.Json.Serialization;

[JsonSerializable(typeof(ServiceApp.Settings))]
[JsonSerializable(typeof(ServiceState.Data))]
internal partial class DiskJson : JsonSerializerContext;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(ServiceApp.Credentials))]
[JsonSerializable(typeof(ServiceState.Edit))]
[JsonSerializable(typeof(ServiceApp.SetupStatus))]
[JsonSerializable(typeof(ServiceApp.ConfigStatus))]
[JsonSerializable(typeof(ServiceApp.QueryStatus))]
[JsonSerializable(typeof(string))]
internal partial class AdminJson : JsonSerializerContext;
