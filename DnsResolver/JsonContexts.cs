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
[JsonSerializable(typeof(ServiceApp.FilteringPause))]
[JsonSerializable(typeof(ServiceApp.QueryStatus))]
[JsonSerializable(typeof(LocalRewrites.Change))]
[JsonSerializable(typeof(LocalRewrites.Entry[]))]
[JsonSerializable(typeof(FilterLists.ListChange))]
[JsonSerializable(typeof(FilterLists.SafeBrowsingChange))]
[JsonSerializable(typeof(FilterLists.RefreshSchedule))]
[JsonSerializable(typeof(DomainCheck.Request), TypeInfoPropertyName = "DomainCheckRequest")]
[JsonSerializable(typeof(DomainCheck.Result), TypeInfoPropertyName = "DomainCheckResult")]
[JsonSerializable(typeof(string))]
internal partial class AdminJson : JsonSerializerContext;

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(ResolverLogs.Event))]
[JsonSerializable(typeof(RecentQueries.Query))]
internal partial class LogJson : JsonSerializerContext;
