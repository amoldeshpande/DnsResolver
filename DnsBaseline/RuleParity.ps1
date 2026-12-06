param([Parameter(Mandatory)][string]$Workspace)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Workspace).ProviderPath
$work = Join-Path $root 'work'
$reference = Join-Path $work 'AdGuardHome/AdGuardHome.exe'
if ((& $reference --version | Out-String) -notmatch '\bv1\.0\.0\b') {
    throw 'The comparison requires AdGuard Home v1.0.0.'
}
$run = Join-Path $work ('rule-parity-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $run | Out-Null
$rules = @(
    'only.parity.example',
    '||blocked.parity.example^',
    '||allowlist-block.parity.example^$important',
    '|edgeservices.bing.com^$dnsrewrite=192.0.2.42',
    '@@|start.duckduckgo.com^',
    '|www.google.ca^',
    '||allowlist-rewrite.parity.example^$dnsrewrite=192.0.2.90',
    '||allowlist-device.parity.example^',
    '@@||allowed.blocked.parity.example^',
    '||blocked.allowed.blocked.parity.example^',
    'allowed.blocked.parity.example',
    '0.0.0.0 hosts.parity.example',
    '192.0.2.30 hosts-address.parity.example hosts-second.parity.example # comment',
    '192.0.2.31 hosts-address.parity.example',
    '192.0.2.30 hosts-address.parity.example',
    '2001:db8::30 hosts-address.parity.example',
    '2001:db8::31 hosts-v6-only.parity.example',
    '192.0.2.32 hosts-exempt.parity.example',
    '@@||hosts-exempt.parity.example^',
    '192.0.2.33 hosts-rewrite.parity.example',
    '||hosts-rewrite.parity.example^$dnsrewrite=192.0.2.34',
    '192.0.2.35 hosts-overlap.parity.example',
    '||hosts-overlap.parity.example^',
    '192.0.2.36 hosts-important.parity.example',
    '||hosts-important.parity.example^$important',
    '||important.parity.example^$important',
    '@@||important.parity.example^',
    '||tie.parity.example^$important',
    '@@||tie.parity.example^$important',
    '@@||important-allow.parity.example^$important',
    '||important-allow.parity.example^',
    '||disabled.parity.example^',
    '||disabled.parity.example^$badfilter',
    '||disabled-exception.parity.example^',
    '@@||disabled-exception.parity.example^',
    '@@||disabled-exception.parity.example^$badfilter',
    '||disabled-priority.parity.example^$important,badfilter',
    '||disabled-priority.parity.example^$important',
    '@@||disabled-priority.parity.example^',
    '||rewrite.parity.example^$dnsrewrite=192.0.2.44',
    '||rewrite.parity.example^$dnsrewrite=NOERROR;A;192.0.2.45',
    '||rewrite.parity.example^$dnsrewrite=NOERROR;AAAA;2001:db8::44',
    '||rewrite.parity.example^$important',
    '@@||ordinary-allow.rewrite.parity.example^',
    '@@||select.rewrite.parity.example^$dnsrewrite=192.0.2.44',
    '@@||no-rewrite.rewrite.parity.example^$dnsrewrite',
    '@@||pass.no-rewrite.rewrite.parity.example^$important',
    '|exact-rewrite.parity.example^$dnsrewrite=192.0.2.42',
    '||alias.parity.example^$dnsrewrite=NOERROR;CNAME;target.parity.example.',
    '||alias.parity.example^$dnsrewrite=192.0.2.99',
    '||alias-full.parity.example^$dnsrewrite=NOERROR;CNAME;full-target.parity.example',
    '||alias-dot.parity.example^$dnsrewrite=NOERROR;CNAME;dot-target.parity.example.',
    '||alias-mixed.parity.example^$dnsrewrite=mixed-target.parity.example',
    '||alias-mixed.parity.example^$dnsrewrite=192.0.2.98',
    '||self.parity.example^$dnsrewrite=self.parity.example',
    '||alias-missing.parity.example^$dnsrewrite=missing-target.parity.example',
    '||alias-chain.parity.example^$dnsrewrite=first-target.parity.example',
    '||empty.parity.example^$dnsrewrite=NOERROR;;',
    '||empty-short.parity.example^$dnsrewrite=NOERROR',
    '||negative.parity.example^$dnsrewrite=NXDOMAIN',
    '||servfail.parity.example^$dnsrewrite=SERVFAIL',
    '||servfail-full.parity.example^$dnsrewrite=SERVFAIL;;',
    '||refused.parity.example^$dnsrewrite=REFUSED;;',
    '||empty-block.parity.example^',
    '||empty-block.parity.example^$dnsrewrite=NOERROR',
    '||refused-block.parity.example^$dnsrewrite=REFUSED',
    '||refused-block.parity.example^$important',
    '||ip-first.parity.example^$dnsrewrite=192.0.2.50',
    '||ip-first.parity.example^$dnsrewrite=NXDOMAIN;;',
    '||code-first.parity.example^$dnsrewrite=REFUSED',
    '||code-first.parity.example^$dnsrewrite=192.0.2.50',
    '||alias-first.parity.example^$dnsrewrite=target.parity.example',
    '||alias-first.parity.example^$dnsrewrite=NXDOMAIN',
    '||code-before-alias.parity.example^$dnsrewrite=REFUSED',
    '||code-before-alias.parity.example^$dnsrewrite=target.parity.example',
    '||empty-with-ip.parity.example^$dnsrewrite=NOERROR',
    '||empty-with-ip.parity.example^$dnsrewrite=192.0.2.51',
    '||ip-with-empty.parity.example^$dnsrewrite=192.0.2.51',
    '||ip-with-empty.parity.example^$dnsrewrite=NOERROR;;',
    '||code-pair.parity.example^$dnsrewrite=NXDOMAIN',
    '||code-pair.parity.example^$dnsrewrite=REFUSED',
    '||reverse-pair.parity.example^$dnsrewrite=REFUSED',
    '||reverse-pair.parity.example^$dnsrewrite=NXDOMAIN',
    '||except-code.parity.example^$dnsrewrite=REFUSED;;',
    '||except-code.parity.example^$dnsrewrite=192.0.2.52',
    '@@||except-code.parity.example^$dnsrewrite=REFUSED',
    '||except-all-code.parity.example^$dnsrewrite=NXDOMAIN',
    '@@||except-all-code.parity.example^$dnsrewrite',
    '||blocked-target.parity.example^',
    '||192.0.2.77^',
    '||2001:db8::77^',
    '@@||allow-answer.parity.example^',
    '||rewrite-skip-answer.parity.example^$dnsrewrite=blocked-target.parity.example',
    '||rewrite-skip-ip.parity.example^$dnsrewrite=192.0.2.77',
    '||blocked-subtree.parity.example^',
    '@@||allowed.blocked-subtree.parity.example^',
    '@@||hint-allow-query.parity.example^',
    '@@||192.0.2.78^',
    '||hint-rewrite.parity.example^$dnsrewrite=hint-v4.parity.example',
    '||typed-aaaa.parity.example^$dnstype=AAAA',
    '||typed-caa.parity.example^$dnstype=CAA',
    '||typed-list.parity.example^$dnstype=a|aaaa',
    '||typed-exclude.parity.example^$dnstype=~A|~CNAME',
    '||typed-mixed.parity.example^$dnstype=~AAAA|A',
    '||typed-unknown.parity.example^$dnstype=NOTATYPE',
    '||typed-exception.parity.example^',
    '@@||typed-exception.parity.example^$dnstype=A',
    '||typed-important.parity.example^$important,dnstype=A|AAAA',
    '@@||typed-important.parity.example^',
    '@@||typed-important.parity.example^$dnstype=AAAA,important',
    '||typed-disabled.parity.example^$dnstype=A,badfilter',
    '||typed-disabled.parity.example^$dnstype=A',
    '||typed-disabled.parity.example^$dnstype=AAAA',
    '||typed-disabled-exception.parity.example^',
    '@@||typed-disabled-exception.parity.example^$dnstype=A',
    '@@||typed-disabled-exception.parity.example^$badfilter,dnstype=A',
    '||typed-disabled-important.parity.example^$important,dnstype=A,badfilter',
    '||typed-disabled-important.parity.example^$important,dnstype=A',
    '||typed-disabled-important.parity.example^$dnstype=A,important',
    '@@||typed-disabled-important.parity.example^',
    '||typed-disable-case.parity.example^$dnstype=aaaa,badfilter',
    '||typed-disable-case.parity.example^$dnstype=AAAA',
    '||typed-disable-order.parity.example^$dnstype=AAAA|A,badfilter',
    '||typed-disable-order.parity.example^$dnstype=A|AAAA',
    '||typed-cname-target.parity.example^$dnstype=CNAME',
    '||typed-a-target.parity.example^$dnstype=A',
    '@@||typed-allow-query.parity.example^$dnstype=A',
    '||192.0.2.79^$dnstype=A',
    '||192.0.2.80^$dnstype=HTTPS',
    '||2001:db8::80^$dnstype=AAAA',
    '||client-ipv4.parity.example^$client=127.0.0.2',
    '||client-cidr.parity.example^$client=127.0.0.0/24|~127.0.0.2',
    '||client-cidr-hostbits.parity.example^$client=127.0.0.9/24',
    '||client-v6.parity.example^$client=::1',
    '||client-v6-cidr.parity.example^$client=::/120',
    '||client-exclude.parity.example^$client=~127.0.0.2',
    '||client-exception.parity.example^',
    '@@||client-exception.parity.example^$client=127.0.0.2,dnstype=A',
    '||client-important.parity.example^$client=127.0.0.2,dnstype=A,important',
    '@@||client-important.parity.example^',
    '||client-disabled.parity.example^$client=127.0.0.2|::1,dnstype=A,important',
    '||client-disabled.parity.example^$badfilter,important,dnstype=A,client=::1|127.0.0.2',
    '||client-disabled.parity.example^$client=127.0.0.1,dnstype=A,important',
    '||client-answer-target.parity.example^$client=127.0.0.2,dnstype=CNAME',
    '@@||client-allow-answer.parity.example^$client=127.0.0.2,dnstype=A',
    '||192.0.2.81^$dnstype=A,client=127.0.0.2',
    '||named-exact.parity.example^$client=''Living Room TV''',
    '||named-range.parity.example^$client=''Work Group''',
    '||named-broad.parity.example^$client=''LAN Group''',
    '||named-case.parity.example^$client=''living room tv''',
    '||named-other.parity.example^$client=~''Living Room TV''',
    '||named-list.parity.example^$client=''Living Room TV''|''Work Group'',dnstype=AAAA',
    '||named-escaped.parity.example^$client="Lab\, Kid''s \| Tablet"',
    '||named-old.parity.example^$client=''Old Room Name''',
    '||named-renamed.parity.example^$client=''New Room Name''',
    '||named-response-target.parity.example^$client=''Living Room TV'',dnstype=CNAME',
    '||named-exception.parity.example^',
    '@@||named-exception.parity.example^$client=''Living Room TV'',dnstype=A',
    '||named-disabled.parity.example^$client=''Living Room TV'',important',
    '||named-disabled.parity.example^$important,client="Living Room TV",badfilter',
    '||tag-tv.parity.example^$ctag=device_tv',
    '||tag-any.parity.example^$ctag=device_tv|device_tablet',
    '||tag-exclude.parity.example^$ctag=~user_child',
    '||tag-combined-list.parity.example^$ctag=device_tv|device_pc|~user_child',
    '||tag-unknown.parity.example^$ctag=~not_a_built_in_tag',
    '||tag-unknown-positive.parity.example^$ctag=not_a_built_in_tag',
    '||tag-known-or-unknown.parity.example^$ctag=not_a_built_in_tag|device_tv',
    '||tag-exception.parity.example^',
    '@@||tag-exception.parity.example^$ctag=device_tv,dnstype=A',
    '||tag-important.parity.example^$ctag=user_child,client=''Living Room TV'',dnstype=A,important',
    '@@||tag-important.parity.example^',
    '||tag-disabled.parity.example^$ctag=device_tv|user_child,client=''Living Room TV'',dnstype=A,important',
    '||tag-disabled.parity.example^$dnstype=A,badfilter,important,ctag=user_child|device_tv,client=''Living Room TV''',
    '||tag-response-target.parity.example^$ctag=device_tv,dnstype=CNAME',
    '@@||tag-allow-response.parity.example^$ctag=device_tv,dnstype=A',
    '||192.0.2.82^$ctag=user_child,dnstype=A',
    '||tag-new.parity.example^$ctag=device_phone',
    '@@||allowed.youtube.com^',
    '||ordinary.youtube.com^',
    '||rewrite.youtube.com^$dnsrewrite=192.0.2.99',
    '||ads-*.wildcard.parity.example^',
    '@@||ads-safe-*.wildcard.parity.example^',
    '||ads-safe-force-*.wildcard.parity.example^$important',
    '@@||ads-safe-force-exempt-*.wildcard.parity.example^$important',
    '||disabled-*.wildcard.parity.example^$dnstype=A,ctag=device_tv',
    '||disabled-*.wildcard.parity.example^$badfilter,ctag=device_tv,dnstype=A',
    '||scoped-*.wildcard.parity.example^$ctag=device_tv,dnstype=A',
    '||target-*.wildcard.parity.example^$dnstype=CNAME',
    '||country.wildcard.*^',
    '||198.51.100.*^$client=127.0.0.2,dnstype=A',
    '||denyallow.parity.example^$denyallow=docs.denyallow.parity.example|cdn.denyallow.parity.example',
    '||private.docs.denyallow.parity.example^',
    '||override.parity.example^',
    '@@||override.parity.example^$denyallow=private.override.parity.example',
    '||ads-*.relative.parity.example^$denyallow=ads-safe.relative.parity.example,dnstype=A,ctag=device_tv',
    '||disabled-exclusions.parity.example^$denyallow=docs.disabled-exclusions.parity.example,dnstype=A',
    '||disabled-exclusions.parity.example^$dnstype=A,badfilter,denyallow=docs.disabled-exclusions.parity.example',
    '||198.51.100.*^$client=127.0.0.1,dnstype=A,denyallow=excluded.parity.example',
    '||exact.anchor.parity.example^|',
    '||wild-*.anchor.parity.example^|',
    '||allow.anchor.parity.example^',
    '@@||safe.allow.anchor.parity.example^|',
    '||prefix.anchor.parity.example',
    '||regional.anchor.',
    '||wild-*.prefix.anchor.parity.example',
    '||disabled.anchor.parity.example^|$badfilter',
    '||disabled.anchor.parity.example^',
    '.unanchored.parity.example^',
    '-tracker.unanchored2.parity.example^',
    '*promo.unanchored3.parity.example^',
    'analytics-*.unanchored4.parity.example',
    '||metric.parity.example^',
    '@@-safe.metric.parity.example^|',
    '-off.switch.parity.example^',
    '-off.switch.parity.example^$badfilter',
    '-typed.switch.parity.example^$dnstype=A,ctag=device_tv',
    'plain-stays-exact.parity.example',
    'plain-stays-exact.parity.example$badfilter',
    '|piwik.start.',
    '|root.start.parity.example^',
    '|cdn-*.start.parity.example^|',
    '||safe.start.parity.example^',
    '@@|safe.start.parity.example^|',
    '|disabled.start.parity.example^|',
    '|disabled.start.parity.example^|$badfilter',
    '|typed.start.parity.example^$dnstype=A,ctag=device_tv',
    '/^regex-[0-9]+\.parity\.example$/',
    '@@/^regex-42\.parity\.example$/',
    '/^regex-typed\d+\.parity\.example$/$dnstype=A,ctag=device_tv',
    '/^regex-disable\d+\.parity\.example$/',
    '/^regex-disable\d+\.parity\.example$/$badfilter',
    '/^https:\/\/scheme-only\.parity\.example$/',
    '://scheme-only-wild*.parity.example^',
    '||url-exception.parity.example^',
    '@@://url-exception.parity.example^|',
    '/^203\.0\.113\.77$/',
    '||rewrite-txt.parity.example^$dnsrewrite=NOERROR;TXT;hello world; example',
    '||rewrite-txt.parity.example^$dnsrewrite=NOERROR;TXT;second',
    '@@||rewrite-txt.parity.example^$dnsrewrite=NOERROR;TXT;second',
    '||rewrite-mx.parity.example^$dnsrewrite=NOERROR;MX;10 mail.parity.example',
    '||_rewrite._tcp.parity.example^$dnsrewrite=NOERROR;SRV;10 60 8080 host.parity.example',
    '||_unavailable._tcp.parity.example^$dnsrewrite=NOERROR;SRV;0 0 0 .',
    '||7.113.0.203.in-addr.arpa^$dnsrewrite=NOERROR;PTR;ptr.parity.example.',
    '||rewrite-https.parity.example^$dnsrewrite=NOERROR;HTTPS;1 . ipv6hint=2001:db8::46 port=8443 alpn=h3 ipv4hint=192.0.2.46 mandatory=alpn no-default-alpn=',
    '||rewrite-svcb.parity.example^$dnsrewrite=NOERROR;SVCB;2 edge.parity.example dohpath=/dns-query{?dns} ech=AQID alpn=h2',
    '||rewrite-binding-alias.parity.example^$dnsrewrite=NOERROR;HTTPS;0 edge.parity.example',
    '||rewrite-binding-ignored.parity.example^$dnsrewrite=NOERROR;HTTPS;1 . port=invalid ipv4hint=invalid unknown=value',
    '||rewrite-binding-malformed.parity.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn',
    '||scoped-rewrite.parity.example^$dnsrewrite=192.0.2.30',
    '||scoped-rewrite.parity.example^$client=127.0.0.2,dnsrewrite=192.0.2.31',
    '||staging-rewrite.parity.example^$dnsrewrite=192.0.2.40',
    '@@||staging-rewrite.parity.example^$client=''Living Room TV'',dnsrewrite=192.0.2.40',
    '||staging-rewrite.parity.example^$dnsrewrite=192.0.2.41,client=''Living Room TV''',
    '||typed-rewrite.parity.example^$dnsrewrite=2001:db8::23',
    '||typed-rewrite.parity.example^$ctag=device_tv,dnstype=A,dnsrewrite=192.0.2.42',
    '||staging-only.parity.example^$client=127.0.0.2,dnsrewrite=192.0.2.43',
    '||except-scoped.parity.example^$dnsrewrite=192.0.2.44',
    '@@||except-scoped.parity.example^$dnsrewrite,client=127.0.0.2',
    '||rewrite-skip-domain.parity.example^$denyallow=login.rewrite-skip-domain.parity.example|docs.rewrite-skip-domain.parity.example,dnsrewrite=192.0.2.50',
    '||rewrite-disable.parity.example^$dnsrewrite=192.0.2.51,badfilter',
    '||rewrite-disable.parity.example^$dnsrewrite=192.0.2.51',
    '||rewrite-disable.parity.example^$dnsrewrite=192.0.2.52',
    '||rewrite-disable-client.parity.example^$client=127.0.0.2,dnsrewrite=192.0.2.53',
    '||rewrite-disable-client.parity.example^$client=127.0.0.1,dnsrewrite=192.0.2.53',
    '||rewrite-disable-client.parity.example^$dnsrewrite=192.0.2.53,badfilter,client=127.0.0.2',
    '||rewrite-disable-scope.parity.example^$denyallow=docs.rewrite-disable-scope.parity.example,dnsrewrite=192.0.2.54',
    '||rewrite-disable-scope.parity.example^$dnsrewrite=192.0.2.54,badfilter,denyallow=login.rewrite-disable-scope.parity.example',
    '||rewrite-disable-exception.parity.example^$dnsrewrite=192.0.2.55',
    '@@||rewrite-disable-exception.parity.example^$dnsrewrite,client=127.0.0.2',
    '@@||rewrite-disable-exception.parity.example^$client=127.0.0.2,badfilter,dnsrewrite',
    '||important-rewrite-all.parity.example^$dnsrewrite=192.0.2.61,important',
    '||important-rewrite-all.parity.example^$dnsrewrite=192.0.2.62',
    '@@||important-rewrite-all.parity.example^$dnsrewrite',
    '||important-rewrite-one.parity.example^$important,dnsrewrite=192.0.2.63',
    '@@||important-rewrite-one.parity.example^$dnsrewrite=192.0.2.63',
    '||important-rewrite-scoped.parity.example^$important,dnsrewrite=192.0.2.64',
    '||important-rewrite-scoped.parity.example^$dnsrewrite=192.0.2.65',
    '@@||important-rewrite-scoped.parity.example^$client=127.0.0.2,important,dnsrewrite=192.0.2.64',
    '||important-rewrite-bypass.parity.example^$important,dnsrewrite=192.0.2.66',
    '@@||important-rewrite-bypass.parity.example^$important,dnsrewrite',
    '||important-rewrite-mixed.parity.example^$important,dnsrewrite=192.0.2.67',
    '||important-rewrite-mixed.parity.example^$dnsrewrite=192.0.2.68',
    '||media-*.pattern-rewrite.parity.example^$dnsrewrite=192.0.2.71',
    '@@||media-test-*.pattern-rewrite.parity.example^$dnsrewrite=192.0.2.71',
    '/^news[0-9]+\.pattern-rewrite\.parity\.example$/$dnsrewrite=192.0.2.72,client=127.0.0.2,dnstype=A',
    '/^archive[0-9]+\.pattern-rewrite\.parity\.example$/$dnsrewrite=192.0.2.73,important',
    '@@||archive*.pattern-rewrite.parity.example^$dnsrewrite,important,client=127.0.0.2'
)
$registrations = @(
    @{Name='Inherits services';Addresses=@('127.0.0.3');Tags=@();UseGlobalServices=$true},
    @{Name='Services off';Addresses=@('127.0.0.4');Tags=@();UseGlobalServices=$false;SafeSearchProviders=@()},
    @{Name='Rules bypassed';Addresses=@('127.0.0.5');Tags=@();BypassFilterRules=$true;SafeSearchProviders=@('Bing','YouTube');
        ServicePolicy=@{Services=@('YouTube');TimeZone='UTC';Pauses=@()}},
    @{Name='LAN Group';Addresses=@('127.0.0.0/24');Tags=@('device_phone')},
    @{Name='Work Group';Addresses=@('127.0.0.0/28');Tags=@('device_pc','os_windows');
        ServicePolicy=@{Services=@('YouTube');TimeZone='UTC';Pauses=@(0..6 | ForEach-Object { @{Day=$_;Start=0;End=1440} })}},
    @{Name='Living Room TV';Addresses=@('127.0.0.2','127.0.0.33');Tags=@('device_tv','user_child');
        ServicePolicy=@{Services=@('YouTube','Twitch');TimeZone='UTC';Pauses=@()}},
    @{Name="Lab, Kid's | Tablet";Addresses=@('::1');Tags=@('device_tablet','os_linux')}
)
$globalServicePolicy = @{Services=@('Steam');TimeZone='UTC';Pauses=@()}
$safeSearchProviders = @('Bing','DuckDuckGo','Ecosia','Google','Pixabay','Yandex','YouTube')
$catalog = @(Get-Content (Join-Path $root 'outputs/DnsResolver/ServiceCatalog.tsv') | ForEach-Object {
    $fields = $_.Split([char]9)
    [pscustomobject]@{Id=$fields[0];Name=$fields[1];Rules=$fields[2..($fields.Length-1)]}
})
$serviceIds = @{}
foreach ($entry in $catalog) { $serviceIds[$entry.Name] = $entry.Id }
$serviceSources = @{}
for ($index=0; $index -lt $catalog.Length; $index++) {
    $entry = $catalog[$index]
    $source = "127.0.0.$($index + 40)"
    $serviceSources[$entry.Id] = $source
    $registrations += @{Name="Catalog $($entry.Id)";Addresses=@($source);
        ServicePolicy=@{Services=@($entry.Name);TimeZone='UTC';Pauses=@()}}
}
$resolverData = Join-Path $run 'resolver'
New-Item -ItemType Directory $resolverData | Out-Null
$logDirectory = (New-Item -ItemType Directory (Join-Path $resolverData 'logs')).FullName
$expiredLog = Join-Path $logDirectory 'service-20000101T0000000000000-fixture.jsonl'
'{}' | Set-Content -LiteralPath $expiredLog -Encoding ascii
(Get-Item -LiteralPath $expiredLog).LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(-15)
@{DnsAddresses=@('127.0.0.1','::1');DnsPort=15655;Workers=2;AdminAddress='127.0.0.1:15681'} |
    ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $resolverData 'listeners.json')
$remoteRewrite = '||rewrite-disable.parity.example^$dnsrewrite=192.0.2.51'
$blockListId = [guid]::NewGuid()
$allowListId = [guid]::NewGuid()
$listUpdated = [DateTimeOffset]::UtcNow
$remoteAllowlist = @(
    'allowlist-block.parity.example',
    '@@||allowlist-rewrite.parity.example^',
    '||allowlist-device.parity.example^$client=127.0.0.2',
    'downloaded-allow-only.parity.example',
    'downloaded-list-conflict.parity.example'
) -join [Environment]::NewLine
$remoteBlocklist = "||list-only.parity.example^`n||downloaded-list-conflict.parity.example^"
$filterFiles = Join-Path $run 'data/filters'
New-Item -ItemType Directory -Force $filterFiles | Out-Null
$remoteAllowlist | Set-Content -Encoding ascii (Join-Path $filterFiles '1.txt')
$remoteBlocklist | Set-Content -Encoding ascii (Join-Path $filterFiles '2.txt')
$customRules = $rules | Where-Object { $_ -ne $remoteRewrite }
@{Settings=@{Upstream='127.0.0.1:15654';CustomRules=($customRules -join [Environment]::NewLine);
    Clients=$registrations;GlobalServicePolicy=$globalServicePolicy;SafeSearchProviders=$safeSearchProviders};
    Lists=@(
        @{Id=$blockListId;Url='https://127.0.0.1:1/block.txt';Allowlist=$false;Enabled=$true;Updated=$listUpdated;
            Rules=($remoteRewrite + "`n" + $remoteBlocklist);LastAttempt=$listUpdated.AddHours(-2)},
        @{Id=$allowListId;Url='https://127.0.0.1:1/allow.txt';Allowlist=$true;Enabled=$true;Updated=$listUpdated;
            Rules=$remoteAllowlist}
    );
    Salt=$null;Password=$null} |
    ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $resolverData 'state.json')
$config = Join-Path $run 'AdGuardHome.yaml'
$yamlRules = ($rules | ForEach-Object { "  - '" + $_.Replace("'","''") + "'" }) -join [Environment]::NewLine
$yamlClients = $(foreach ($client in $registrations) {
    "    - name: '" + $client.Name.Replace("'","''") + "'"
    if ($null -ne $client.SafeSearchProviders -or $client.BypassFilterRules) {
        '      use_global_settings: false'
        '      filtering_enabled: ' + (-not $client.BypassFilterRules).ToString().ToLowerInvariant()
        '      safe_search:'
        '        enabled: ' + ($client.SafeSearchProviders.Count -gt 0).ToString().ToLowerInvariant()
        foreach ($provider in $client.SafeSearchProviders) { '        ' + $provider.ToLowerInvariant() + ': true' }
    } else {
        '      use_global_settings: true'
    }
    '      ids:'
    foreach ($address in $client.Addresses) { "        - '$address'" }
    '      tags:'
    foreach ($tag in $client.Tags) { "        - '$tag'" }
    if ($client.UseGlobalServices) {
        '      use_global_blocked_services: true'
    } elseif ($client.ServicePolicy) {
        '      use_global_blocked_services: false'
        '      blocked_services:'
        '        ids:'
        foreach ($service in $client.ServicePolicy.Services) { '          - ' + $serviceIds[$service] }
        '        schedule:'
        '          time_zone: UTC'
        foreach ($pause in $client.ServicePolicy.Pauses) {
            '          ' + @('sun','mon','tue','wed','thu','fri','sat')[$pause.Day] + ': {start: 0s, end: 24h}'
        }
    }
}) -join [Environment]::NewLine
@"
schema_version: 35
http:
  address: 127.0.0.1:15680
dns:
  bind_hosts: [127.0.0.1, '::1']
  port: 15653
  upstream_dns: ['127.0.0.1:15654']
  bootstrap_dns: []
  use_private_ptr_resolvers: false
  ratelimit: 0
  cache_enabled: false
filtering:
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: nxdomain
  blocked_response_ttl: 10
  safe_search: {enabled: true, bing: true, duckduckgo: true, ecosia: true, google: true, pixabay: true, yandex: true, youtube: true}
  blocked_services:
    ids: [steam]
    schedule:
      time_zone: UTC
filters:
  - enabled: true
    url: https://blocklist.parity.example/rules.txt
    name: Parity blocklist
    id: 2
whitelist_filters:
  - enabled: true
    url: https://allowlist.parity.example/rules.txt
    name: Parity allowlist
    id: 1
clients:
  persistent:
$yamlClients
user_rules:
$yamlRules
querylog:
  enabled: false
statistics:
  enabled: false
"@ | Set-Content -LiteralPath $config -Encoding ascii

$env:DOTNET_CLI_HOME = Join-Path $work 'dotnet-home'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$artifacts = Join-Path $work 'parity-build'
dotnet build (Join-Path $root 'outputs/DnsFilter.slnx') -m:1 -c Release --artifacts-path $artifacts -p:NuGetAudit=false
if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }

$upstream = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,15654))
$upstreamTcp = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,15654)
$processes = @()
function Start-Resolver([string]$Path,[string[]]$Arguments,[string]$Label) {
    Start-Process -FilePath $Path -ArgumentList $Arguments -WindowStyle Hidden -PassThru -WorkingDirectory $run `
        -RedirectStandardOutput (Join-Path $run "$Label.out") -RedirectStandardError (Join-Path $run "$Label.err")
}
function Read-DnsName([byte[]]$Message,[ref]$Position) {
    $cursor = $Position.Value
    $jumped = $false
    $labels = [Collections.Generic.List[string]]::new()
    for ($steps=0; $steps -lt 128 -and $cursor -lt $Message.Length; $steps++) {
        $length = $Message[$cursor++]
        if (($length -band 192) -eq 192) {
            $target = 256 * ($length -band 63) + $Message[$cursor++]
            if ($target -ge $cursor - 2) { throw 'Invalid DNS name pointer.' }
            if (!$jumped) { $Position.Value = $cursor }
            $jumped = $true
            $cursor = $target
        }
        elseif ($length -eq 0) {
            if (!$jumped) { $Position.Value = $cursor }
            return $labels -join '.'
        }
        else {
            $labels.Add([Text.Encoding]::ASCII.GetString($Message,$cursor,$length))
            $cursor += $length
        }
    }
    throw 'Invalid DNS name.'
}
function Write-DnsName([string]$Name) {
    foreach ($label in $Name.Split('.')) {
        [byte]$label.Length
        [Text.Encoding]::ASCII.GetBytes($label)
    }
    [byte]0
}
function Write-DnsAnswer([byte[]]$Owner,[byte]$Type,[byte[]]$Value) {
    $Owner
    [byte[]]@(0,$Type,0,1,0,0,0,60,0,$Value.Length)
    $Value
}
function Invoke-SyntheticUpstream {
    $upstreamConnection = $null
    $requestPacket = $null
    if ($upstream.Available -gt 0) {
        $peer = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        $requestPacket = $upstream.Receive([ref]$peer)
    } elseif ($upstreamTcp.Pending()) {
        $upstreamConnection = $upstreamTcp.AcceptTcpClient()
        $upstreamConnection.ReceiveTimeout = 500
        $upstreamStream = $upstreamConnection.GetStream()
        $upstreamReader = [IO.BinaryReader]::new($upstreamStream)
        $size = 256 * $upstreamReader.ReadByte() + $upstreamReader.ReadByte()
        $requestPacket = $upstreamReader.ReadBytes($size)
    }
    if ($requestPacket) {

        $questionEnd = 12
        $forwarded = Read-DnsName $requestPacket ([ref]$questionEnd)
        $questionEnd += 4
        $requestPacket[2] = 129
        $requestPacket[3] = 128
        $answerCount = 1
        $record = if ($forwarded -eq 'missing-target.parity.example') {
            $requestPacket[3] = 131
        } elseif ($forwarded -eq 'first-target.parity.example') {
            @(192,12,0,5,0,1,0,0,0,60,0,7,4,108,101,97,102,192,12)
        } elseif ($forwarded -in 'block-answer.parity.example','allow-answer.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'blocked-target.parity.example')
        } elseif ($forwarded -eq 'allowed-target-answer.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'allowed.blocked-subtree.parity.example')
        } elseif ($forwarded -eq 'hosts-target-answer.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'hosts-address.parity.example')
        } elseif ($forwarded -eq 'chain-answer.parity.example') {
            $answerCount = 3
            $intermediate = Write-DnsName 'hop.parity.example'
            $blocked = Write-DnsName 'blocked-target.parity.example'
            Write-DnsAnswer @(192,12) 5 $intermediate
            Write-DnsAnswer $intermediate 5 $blocked
            Write-DnsAnswer $blocked 1 @(192,0,2,1)
        } elseif ($forwarded -in 'block-ipv4.parity.example','blocked-target.parity.example') {
            $answerCount = 2
            Write-DnsAnswer @(192,12) 1 @(192,0,2,1)
            Write-DnsAnswer @(192,12) 1 @(192,0,2,77)
        } elseif ($forwarded -eq 'block-ipv6.parity.example') {
            Write-DnsAnswer @(192,12) 28 ([Net.IPAddress]::Parse('2001:db8::77').GetAddressBytes())
        } elseif ($forwarded -in 'typed-cname-answer.parity.example','typed-allow-query.parity.example','typed-a-answer.parity.example') {
            $target = if ($forwarded.StartsWith('typed-a-answer')) {
                'typed-a-target.parity.example'
            } else {
                'typed-cname-target.parity.example'
            }
            $answerCount = 2
            $wireName = Write-DnsName $target
            Write-DnsAnswer @(192,12) 5 $wireName
            if ($Type -eq 28) {
                Write-DnsAnswer $wireName 28 ([Net.IPAddress]::Parse('2001:db8::1').GetAddressBytes())
            } else {
                Write-DnsAnswer $wireName 1 @(192,0,2,1)
            }
        } elseif ($forwarded -eq 'typed-address-a.parity.example') {
            Write-DnsAnswer @(192,12) 1 @(192,0,2,79)
        } elseif ($forwarded -eq 'typed-address-https.parity.example') {
            Write-DnsAnswer @(192,12) 1 @(192,0,2,80)
        } elseif ($forwarded -eq 'typed-address-v6.parity.example') {
            Write-DnsAnswer @(192,12) 28 ([Net.IPAddress]::Parse('2001:db8::80').GetAddressBytes())
        } elseif ($forwarded -in 'client-answer.parity.example','client-allow-answer.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'client-answer-target.parity.example')
        } elseif ($forwarded -eq 'client-address.parity.example') {
            Write-DnsAnswer @(192,12) 1 @(192,0,2,81)
        } elseif ($forwarded -eq 'wildcard-response.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'target-ads.wildcard.parity.example')
        } elseif ($forwarded -eq 'wildcard-address.parity.example') {
            Write-DnsAnswer @(192,12) 1 @(198,51,100,7)
        } elseif ($forwarded -eq 'denyallow-response.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'deep.docs.denyallow.parity.example')
        } elseif ($forwarded -eq 'regex-response.parity.example') {
            Write-DnsAnswer @(192,12) 1 @(203,0,113,77)
        } elseif ($forwarded -eq 'named-response.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'named-response-target.parity.example')
        } elseif ($forwarded -in 'tag-response.parity.example','tag-allow-response.parity.example') {
            Write-DnsAnswer @(192,12) 5 (Write-DnsName 'tag-response-target.parity.example')
        } elseif ($forwarded -eq 'tag-address.parity.example') {
            Write-DnsAnswer @(192,12) 1 @(192,0,2,82)
        } elseif ($forwarded.StartsWith('hint-')) {
            $rdata = switch ($forwarded.Split('.')[0]) {
                'hint-v6' { @(0,1,0,0,6,0,16) + [Net.IPAddress]::Parse('2001:db8::77').GetAddressBytes() }
                'hint-mixed' { @(0,1,0,0,4,0,8,192,0,2,1,192,0,2,77) }
                'hint-allow-first' { @(0,1,0,0,4,0,8,192,0,2,78,192,0,2,77) }
                'hint-block-first' { @(0,1,0,0,4,0,8,192,0,2,77,192,0,2,78) }
                'hint-none' { @(0,1,0,0,3,0,2,1,187) }
                'hint-alias-mode' { @(0,0) + (Write-DnsName 'blocked-target.parity.example') }
                'hint-allowed' { @(0,1,0,0,4,0,4,192,0,2,1) }
                'hint-typed-a' { @(0,1,0,0,4,0,4,192,0,2,79) }
                'hint-typed-https' { @(0,1,0,0,4,0,4,192,0,2,80) }
                'hint-typed-v6' { @(0,1,0,0,6,0,16) + [Net.IPAddress]::Parse('2001:db8::80').GetAddressBytes() }
                default { @(0,1,0,0,4,0,4,192,0,2,77) }
            }
            Write-DnsAnswer @(192,12) $Type $rdata
        } elseif ($Type -eq 1) {
            @(192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,1)
        } elseif ($Type -eq 28) {
            @(192,12,0,28,0,1,0,0,0,60,0,16,32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,1)
        }
        $requestPacket[6] = 0
        $requestPacket[7] = if ($null -eq $record) { 0 } else { $answerCount }
        [Array]::Clear($requestPacket,8,4)
        [byte[]]$answer = $requestPacket[0..($questionEnd - 1)]
        if ($null -ne $record) { $answer += [byte[]]$record }
        if ($upstreamConnection) {
            try {
                [byte[]]$frame = @([byte]($answer.Length -shr 8),[byte]($answer.Length -band 255)) + $answer
                $upstreamStream.Write($frame,0,$frame.Length)
            } finally { $upstreamConnection.Dispose() }
        } else {
            [void]$upstream.Send($answer,$answer.Length,$peer)
        }
        return $forwarded
    }
}
function Invoke-DnsQuery([int]$Port,[string]$Domain,[uint16]$Type,[string]$Source,[switch]$Tcp,
    [switch]$Authority,[switch]$Cacheable) {
    $address = [Net.IPAddress]::Parse($Source)
    $endpoint = [Net.IPEndPoint]::new($address,0)
    $client = if ($Tcp) { [Net.Sockets.TcpClient]::new($endpoint) } else { [Net.Sockets.UdpClient]::new($endpoint) }
    try {
        $serverAddress = if ($address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
            [Net.IPAddress]::IPv6Loopback
        } else {
            [Net.IPAddress]::Loopback
        }
        $client.Connect($serverAddress,$Port)
        $request = [Collections.Generic.List[byte]]::new()
        # Set the AD bit so this comparison exercises forwarding even when the question repeats.
        $flags = if ($Cacheable) { 0 } else { 32 }
        $request.AddRange([byte[]]@(13,47,1,$flags,0,1,0,0,0,0,0,0))
        foreach ($label in $Domain.Split('.')) {
            $request.Add([byte]$label.Length)
            $request.AddRange([Text.Encoding]::ASCII.GetBytes($label))
        }
        $request.AddRange([byte[]]@(0,($Type -shr 8),($Type -band 255),0,1))
        $packet = $request.ToArray()
        $forwarded = '-'
        $client.Client.ReceiveTimeout = 1000
        if ($Tcp) {
            $stream = $client.GetStream()
            $stream.WriteTimeout = 1000
            [byte[]]$frame = @([byte]($packet.Length -shr 8),[byte]($packet.Length -band 255)) + $packet
            $stream.Write($frame,0,$frame.Length)
        } else {
            [void]$client.Send($packet,$packet.Length)
        }

        for ($i=0; $i -lt 100 -and $client.Available -eq 0; $i++) {
            $forwardedName = Invoke-SyntheticUpstream
            if ($forwardedName) { $forwarded = $forwardedName }
            Start-Sleep -Milliseconds 5
        }
        if ($Tcp) {
            $reader = [IO.BinaryReader]::new($stream)
            $size = 256 * $reader.ReadByte() + $reader.ReadByte()
            $response = $reader.ReadBytes($size)
        } else {
            $clientPeer = [Net.IPEndPoint]::new($serverAddress,0)
            $response = $client.Receive([ref]$clientPeer)
        }

        if ($response.Length -lt $packet.Length -or $response[0] -ne 13 -or $response[1] -ne 47 -or
            ($response[2] -band 128) -eq 0) { throw "Invalid DNS response for $Domain." }
        $rcode = $response[3] -band 15
        $answers = 256 * $response[6] + $response[7]
        $offset = 12
        if ((Read-DnsName $response ([ref]$offset)) -ine $Domain) { throw "Wrong question for $Domain." }
        $offset += 4
        $records = for ($i=0; $i -lt $answers; $i++) {
            $owner = Read-DnsName $response ([ref]$offset)
            $rrType = 256 * $response[$offset] + $response[$offset+1]
            $ttl = 16777216 * $response[$offset+4] + 65536 * $response[$offset+5] + 256 * $response[$offset+6] + $response[$offset+7]
            $size = 256 * $response[$offset+8] + $response[$offset+9]
            $offset += 10
            $next = $offset + $size
            $value = switch ($rrType) {
                { $_ -in 5,12 } { Read-DnsName $response ([ref]$offset) }
                { $_ -in 15,33 } {
                    $numberBytes = if ($_ -eq 15) { 2 } else { 6 }
                    $numbers = [Convert]::ToHexString($response,$offset,$numberBytes)
                    $offset += $numberBytes
                    "$numbers $(Read-DnsName $response ([ref]$offset))"
                }
                { $_ -in 1,28 } { [Net.IPAddress]::new([byte[]]$response[$offset..($next-1)]).ToString() }
                default { [Convert]::ToHexString($response,$offset,$size) }
            }
            $offset = $next
            "${owner}:${rrType}:${ttl}=$value"
        }
        $result = "$rcode/$($records -join ',')/$($forwarded.ToLowerInvariant())"
        if ($Authority) {
            $count = 256 * $response[8] + $response[9]
            if ($count -eq 1) {
                $owner = Read-DnsName $response ([ref]$offset)
                $rrType = 256 * $response[$offset] + $response[$offset+1]
                $ttl = 16777216L * $response[$offset+4] + 65536 * $response[$offset+5] + 256 * $response[$offset+6] + $response[$offset+7]
                $result += "/${owner}:${rrType}:$ttl"
            } elseif ($count -ne 0) {
                throw "Unexpected authority count for ${Domain}: $count"
            }
        }
        $result
    }
    finally { $client.Dispose() }
}

try {
    $upstreamTcp.Start()
    $processes += Start-Resolver $reference @('--no-check-update','--no-permcheck','--web-addr','127.0.0.1:15680',
        '--work-dir',('"{0}"' -f $run),'--config',('"{0}"' -f $config)) 'adguard'
    $dll = Join-Path $artifacts 'bin/DnsResolver/release/adguard.dll'
    $processes += Start-Resolver (Get-Command dotnet).Source @(
        ('"{0}"' -f $dll),'--serve',('"{0}"' -f $resolverData)) 'resolver'

    foreach ($port in 15653,15655) {
        for ($i=0; ; $i++) {
            $listenerProbe = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
            try { $listenerProbe.Connect([Net.IPAddress]::Loopback,$port); break }
            catch { if ($i -ge 50) { throw }; Start-Sleep -Milliseconds 100 }
            finally { $listenerProbe.Dispose() }
        }
    }
    $names = @(
        'control','only','child.only','hosts','child.hosts','blocked','child.blocked','unblocked',
        'allowlist-block','child.allowlist-block','allowlist-rewrite','sub.allowlist-rewrite',
        'allowlist-device','allowlist-device@127.0.0.2',
        'allowed.blocked','child.allowed.blocked','blocked.allowed.blocked','IMPORTANT','child.important',
        'tie','child.tie','important-allow','disabled','child.disabled','disabled-exception','disabled-priority',
        'rewrite','rewrite:28','rewrite:5','sub.rewrite','ordinary-allow.rewrite','select.rewrite',
        'no-rewrite.rewrite','pass.no-rewrite.rewrite','exact-rewrite','child.exact-rewrite','alias',
        'alias:28','alias:5','alias-full','alias-full:28','alias-full:5','alias-dot','alias-mixed',
        'self','alias-missing','alias-chain','empty','empty:28','empty-short','negative','negative:28',
        'servfail','servfail-full',
        'refused','refused:5','empty-block','refused-block','ip-first','code-first','alias-first',
        'code-before-alias','empty-with-ip','ip-with-empty','code-pair','reverse-pair','except-code','except-all-code',
        'block-answer','allow-answer','allowed-target-answer','chain-answer','block-ipv4','block-ipv6:28',
        'rewrite-skip-answer','rewrite-skip-ip',
        'hint-v4:65','hint-v4:64','hint-v6:65','hint-v6:64','hint-mixed:65','hint-allow-first:65',
        'hint-block-first:65','hint-none:65','hint-alias-mode:65','hint-allowed:65','hint-allow-query:65',
        'hint-rewrite:65','hint-rewrite:64',
        'typed-aaaa','typed-aaaa:28','typed-caa','typed-caa:257','control:257',
        'typed-list','typed-list:28','typed-list:5','typed-exclude','typed-exclude:5',
        'typed-exclude:28','typed-mixed','typed-mixed:28','typed-mixed:5','typed-unknown','typed-exception',
        'typed-exception:28','typed-important','typed-important:28','typed-important:5','typed-disabled',
        'typed-disabled:28','typed-disabled-exception','typed-disabled-important','typed-disable-case:28',
        'typed-disable-order','typed-disable-order:28',
        'typed-cname-answer','typed-cname-answer:28','typed-a-answer','typed-allow-query','typed-allow-query:28',
        'typed-address-a','typed-address-https','typed-address-v6:28',
        'hint-typed-a:65','hint-typed-https:65','hint-typed-https:64','hint-typed-v6:65',
        'client-ipv4','client-ipv4@127.0.0.2','client-ipv4@::1',
        'client-cidr','client-cidr@127.0.0.2','client-cidr@::1','client-cidr-hostbits',
        'client-v6','client-v6@::1','client-v6-cidr@::1',
        'client-exclude','client-exclude@127.0.0.2','client-exclude@::1',
        'client-exception','client-exception@127.0.0.2','client-exception:28@127.0.0.2',
        'client-important','client-important@127.0.0.2','client-important:28@127.0.0.2',
        'client-disabled','client-disabled@127.0.0.2','client-disabled@::1',
        'client-answer','client-answer@127.0.0.2','client-allow-answer@127.0.0.2',
        'client-address','client-address@127.0.0.2',
        'named-exact','named-exact@127.0.0.2','named-exact@127.0.0.33',
        'named-range','named-range@127.0.0.2','named-range@127.0.0.32',
        'named-broad','named-broad@127.0.0.2','named-broad@127.0.0.32',
        'named-case@127.0.0.2','named-other','named-other@127.0.0.2',
        'named-list:28','named-list:28@127.0.0.2','named-list@127.0.0.2',
        'named-escaped@::1','named-escaped','named-old@127.0.0.2','named-renamed@127.0.0.2',
        'named-response','named-response@127.0.0.2','named-exception:28@127.0.0.2',
        'named-exception@127.0.0.2','named-disabled@127.0.0.2',
        'tag-tv','tag-tv@127.0.0.2','tag-tv@::1','tag-any','tag-any@127.0.0.2','tag-any@::1',
        'tag-exclude','tag-exclude@127.0.0.2','tag-exclude@127.0.1.1',
        'tag-combined-list','tag-combined-list@127.0.0.2','tag-combined-list@::1',
        'tag-unknown','tag-unknown-positive','tag-known-or-unknown','tag-known-or-unknown@127.0.0.2',
        'tag-exception','tag-exception@127.0.0.2','tag-exception:28@127.0.0.2',
        'tag-important','tag-important@127.0.0.2','tag-important:28@127.0.0.2','tag-disabled@127.0.0.2',
        'tag-response','tag-response@127.0.0.2','tag-allow-response@127.0.0.2',
        'tag-address','tag-address@127.0.0.2','tag-new@127.0.0.2',
        'ads-.wildcard','ads-video.wildcard','www.ADS-VIDEO.wildcard',
        'xads-video.wildcard','ads-video.wildcard.parity.example.other',
        'ads-safe-video.wildcard','ads-safe-force-video.wildcard','ads-safe-force-exempt-video.wildcard',
        'disabled-video.wildcard@127.0.0.2','scoped-video.wildcard',
        'scoped-video.wildcard@127.0.0.2','scoped-video.wildcard:28@127.0.0.2',
        'wildcard-response','wildcard-address','wildcard-address@127.0.0.2','country.wildcard',
        'denyallow','ads.denyallow','docs.denyallow','deep.docs.denyallow','CDN.denyallow',
        'xdocs.denyallow','private.docs.denyallow','denyallow-response',
        'override','private.override','disabled-exclusions',
        'ads-video.relative','ads-video.relative@127.0.0.2','ads-safe.relative@127.0.0.2',
        'ads-video.relative:28@127.0.0.2',
        'exact.anchor','deep.exact.anchor','near-exact.anchor','exact.anchor.parity.example.extra',
        'wild-video.anchor','wild-video.anchor.parity.example.extra','safe.allow.anchor',
        'prefix.anchor','prefix.anchor.parity.example.extra','near-prefix.anchor',
        'regional.anchor','wild-ad.prefix.anchor.parity.example.extra','disabled.anchor',
        'unanchored','deep.unanchored','nearunanchored','deep.unanchored.parity.example.extra',
        'foo-tracker.unanchored2','tracker.unanchored2','fooPROMO.unanchored3',
        'prefixanalytics-ads.unanchored4.parity.example.extra',
        'foo-safe.metric','foo-safe.metric.parity.example.other','foo-off.switch',
        'foo-typed.switch','foo-typed.switch@127.0.0.2','foo-typed.switch:28@127.0.0.2',
        'plain-stays-exact','sub.plain-stays-exact',
        'piwik.start','sub.piwik.start','piwik.startup',
        'root.start','sub.root.start','root.start.parity.example.extra',
        'CDN-assets.start','sub.cdn-assets.start','cdn-assets.start.parity.example.extra',
        'safe.start','sub.safe.start','disabled.start',
        'typed.start','typed.start@127.0.0.2','typed.start:28@127.0.0.2',
        'regex-17','REGEX-18','regex-42','regex-false','sub.regex-17','regex-typed3',
        'regex-typed3@127.0.0.2','regex-typed3:28@127.0.0.2','regex-disable8',
        'scheme-only','scheme-only-wildcard','sub.scheme-only-wildcard',
        'url-exception','sub.url-exception','regex-response','rewrite-binding-malformed:65',
        'staging-only','staging-only@127.0.0.2','except-scoped','except-scoped@127.0.0.2',
        'rewrite-skip-domain','ads.rewrite-skip-domain','login.rewrite-skip-domain','deep.docs.rewrite-skip-domain',
        'rewrite-disable-client','login.rewrite-disable-scope',
        'important-rewrite-all','important-rewrite-one','important-rewrite-scoped',
        'important-rewrite-scoped@127.0.0.2','important-rewrite-bypass','important-rewrite-mixed',
        'media-east.pattern-rewrite','sub.media-east.pattern-rewrite','nomedia-east.pattern-rewrite',
        'media-test-east.pattern-rewrite','news17.pattern-rewrite','news17.pattern-rewrite@127.0.0.2',
        'news17.pattern-rewrite:28@127.0.0.2','newsx.pattern-rewrite@127.0.0.2',
        'sub.news17.pattern-rewrite@127.0.0.2','archive2.pattern-rewrite','archive2.pattern-rewrite@127.0.0.2'
    )
    $results = foreach ($name in $names) {
        $clientParts = $name.Split('@', 2)
        $source = if ($clientParts.Length -eq 2) { $clientParts[1] } else { '127.0.0.1' }
        $parts = $clientParts[0].Split(':')
        $domain = "$($parts[0]).parity.example"
        $type = if ($parts.Length -eq 2) { [uint16]$parts[1] } else { [uint16]1 }
        [pscustomobject]@{Stage='Initial';Domain=$domain;Type=$type;Source=$source;
            AdGuard=(Invoke-DnsQuery 15653 $domain $type $source);Resolver=(Invoke-DnsQuery 15655 $domain $type $source)}
    }
    $results += foreach ($case in @(
        @{Domain='downloaded-allow-only.parity.example';Allowed=$true},
        @{Domain='downloaded-list-conflict.parity.example';Allowed=$true},
        @{Domain='child.downloaded-list-conflict.parity.example';Allowed=$false}
    )) {
        foreach ($tcp in $false,$true) {
            $domain = $case.Domain
            $actual = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Tcp:$tcp
            $expected = if ($case.Allowed) { "0/${domain}:1:60=192.0.2.1/$domain" } else { '3//-' }
            if ($actual -cne $expected) { throw "Unexpected downloaded list result for ${domain}: $actual" }
            [pscustomobject]@{Stage=if ($tcp) {'Downloaded lists TCP'} else {'Downloaded lists UDP'};
                Domain=$domain;Type=1;Source='127.0.0.1';
                AdGuard=(Invoke-DnsQuery 15653 $domain 1 '127.0.0.1' -Tcp:$tcp);Resolver=$actual}
        }
    }
    $results += foreach ($case in @(
        @{Name='rewrite-disable';Source='127.0.0.1';Address='192.0.2.52';Ttl=10},
        @{Name='rewrite-disable-client';Source='127.0.0.2';Address='192.0.2.1';Ttl=60},
        @{Name='rewrite-disable-scope';Source='127.0.0.1';Address='192.0.2.54';Ttl=10},
        @{Name='docs.rewrite-disable-scope';Source='127.0.0.1';Address='192.0.2.1';Ttl=60},
        @{Name='rewrite-disable-exception';Source='127.0.0.2';Address='192.0.2.55';Ttl=10}
    )) {
        $domain = "$($case.Name).parity.example"
        $forwarded = if ($case.Ttl -eq 60) { $domain } else { '-' }
        $expected = "0/${domain}:1:$($case.Ttl)=$($case.Address)/$forwarded"
        $actual = Invoke-DnsQuery 15655 $domain 1 $case.Source
        if ($actual -cne $expected) { throw "Unexpected rewrite badfilter result for ${domain}: $actual" }
        [pscustomobject]@{Stage='Rewrite badfilter extension';Domain=$domain;Type=1;Source=$case.Source;
            AdGuard=(Invoke-DnsQuery 15653 $domain 1 $case.Source);Resolver=$actual}
    }
    $results += foreach ($source in '127.0.0.1','127.0.0.2','127.0.0.33','::1') {
        foreach ($domain in 'youtube.com','www.youtube.com','notyoutube.com','twitch.tv',
            'allowed.youtube.com','ordinary.youtube.com','rewrite.youtube.com') {
            [pscustomobject]@{Stage='Service';Domain=$domain;Type=1;Source=$source;
                AdGuard=(Invoke-DnsQuery 15653 $domain 1 $source);Resolver=(Invoke-DnsQuery 15655 $domain 1 $source)}
        }
    }
    $results += foreach ($source in '::1','127.0.0.3','127.0.0.4','127.0.0.2') {
        $domain = 'store.steampowered.com'
        $reply = Invoke-DnsQuery 15653 $domain 1 $source
        if ($reply.StartsWith('3/') -ne ($source -eq '127.0.0.3')) {
            throw "Unexpected global service policy for $source."
        }
        [pscustomobject]@{Stage='Global policy';Domain=$domain;Type=1;Source=$source;
            AdGuard=$reply;Resolver=(Invoke-DnsQuery 15655 $domain 1 $source)}
    }
    $results += [pscustomobject]@{Stage='Global policy for unnamed';Domain='store.steampowered.com';Type=1;Source='127.0.1.1';
        AdGuard=(Invoke-DnsQuery 15653 'store.steampowered.com' 1 '127.0.1.1');
        Resolver=(Invoke-DnsQuery 15655 'store.steampowered.com' 1 '127.0.1.1')}
    if (!$results[-1].AdGuard.StartsWith('3/')) { throw 'Unnamed clients should use the global service policy.' }
    $catalogCases = foreach ($entry in $catalog) {
        $rule = $entry.Rules | Where-Object { $_ -match '^\|\|[a-z0-9.-]+\^$' } | Select-Object -First 1
        if (!$rule) {
            $rule = $entry.Rules | Where-Object { $_ -match '^\|\|[a-z0-9.-]+(?:\^\$dnsrewrite=NXDOMAIN;;)?$' } | Select-Object -First 1
        }
        if ($rule -notmatch '^\|\|([a-z0-9.-]+)') { throw "No representative domain for $($entry.Id)." }
        $domain = $Matches[1]
        @{Id=$entry.Id;Domain=$domain;Type=1;NxDomain=$true}
    }
    $catalogCases += @(
        @{Id='discord';Domain='hammerandchisel.ssl.zendesk.com';Type=1;NxDomain=$true},
        @{Id='discord';Domain='child.hammerandchisel.ssl.zendesk.com';Type=1;NxDomain=$false},
        @{Id='tiktok';Domain='p16-tiktok-a.ibyteimg.com';Type=1;NxDomain=$true},
        @{Id='tiktok';Domain='p16-tiktokish.ibyteimg.com';Type=1;NxDomain=$false},
        @{Id='amazon';Domain='s3.amazonaws.com';Type=1;NxDomain=$true},
        @{Id='amazon';Domain='s3.amazonaws.com';Type=5;NxDomain=$false},
        @{Id='twitch';Domain='twitch.tv';Type=16;NxDomain=$false},
        @{Id='qq';Domain='sample.qq.com';Type=1;NxDomain=$true},
        @{Id='qq';Domain='child.wx.qq.com';Type=1;NxDomain=$false},
        @{Id='qq';Domain='weixin.qq.com';Type=1;NxDomain=$false},
        @{Id='icloud_private_relay';Domain='mask-canary.icloud.com';Type=1;NxDomain=$true},
        @{Id='spotify';Domain='_spotify-connect._tcp.local';Type=1;NxDomain=$true},
        @{Id='vimeo';Domain='sample-vod-adaptive.akamaized.net';Type=1;NxDomain=$true}
    )
    $results += foreach ($case in $catalogCases) {
        $source = $serviceSources[$case.Id]
        $expected = Invoke-DnsQuery 15653 $case.Domain $case.Type $source
        if ($expected.StartsWith('3/') -ne $case.NxDomain) {
            throw "Unexpected reference result for $($case.Id) and $($case.Domain): $expected"
        }
        [pscustomobject]@{Stage="Catalog $($case.Id)";Domain=$case.Domain;Type=$case.Type;Source=$source;
            AdGuard=$expected;Resolver=(Invoke-DnsQuery 15655 $case.Domain $case.Type $source)}
    }
    $results += foreach ($rewrite in @(
        @{Domain='rewrite.parity.example';Type=1;Record='192.0.2.44'},
        @{Domain='rewrite.parity.example';Type=28;Record='2001:db8::44'},
        @{Domain='alias-full.parity.example';Type=5;Record='full-target.parity.example'},
        @{Domain='rewrite-txt.parity.example';Type=16;Record='68656C6C6F'},
        @{Domain='rewrite-mx.parity.example';Type=15;Record='000A mail.parity.example'},
        @{Domain='_rewrite._tcp.parity.example';Type=33;Record='000A003C1F90 host.parity.example'},
        @{Domain='_unavailable._tcp.parity.example';Type=33;Record='000000000000'},
        @{Domain='7.113.0.203.in-addr.arpa';Type=12;Record='ptr.parity.example'},
        @{Domain='rewrite-https.parity.example';Type=65;Record='00010000000002000100010003026833000200000003000220FB00040004C000022E0006001020010DB8000000000000000000000046'},
        @{Domain='rewrite-https.parity.example';Type=1;Record='0//-'},
        @{Domain='rewrite-svcb.parity.example';Type=64;Record='0001000302683200050003010203000700102F646E732D71756572797B3F646E737D'},
        @{Domain='rewrite-binding-alias.parity.example';Type=65;Record='00000465646765'},
        @{Domain='rewrite-binding-ignored.parity.example';Type=65;Record='=000100/'},
        @{Domain='scoped-rewrite.parity.example';Type=1;Record='192.0.2.30/'},
        @{Domain='scoped-rewrite.parity.example';Type=1;Source='127.0.0.2';Record='192.0.2.31'},
        @{Domain='staging-rewrite.parity.example';Type=1;Record='192.0.2.40/'},
        @{Domain='staging-rewrite.parity.example';Type=1;Source='127.0.0.2';Record='192.0.2.41/'},
        @{Domain='typed-rewrite.parity.example';Type=1;Record='0//-'},
        @{Domain='typed-rewrite.parity.example';Type=1;Source='127.0.0.2';Record='192.0.2.42/'},
        @{Domain='typed-rewrite.parity.example';Type=28;Source='127.0.0.2';Record='2001:db8::23/'},
        @{Domain='important-rewrite-all.parity.example';Type=1;Record='192.0.2.61/'},
        @{Domain='important-rewrite-scoped.parity.example';Type=1;Source='127.0.0.2';Record='192.0.2.65/'},
        @{Domain='media-east.pattern-rewrite.parity.example';Type=1;Record='192.0.2.71/'},
        @{Domain='news17.pattern-rewrite.parity.example';Type=1;Source='127.0.0.2';Record='192.0.2.72/'}
    )) {
        $source = $rewrite.Source ?? '127.0.0.1'
        foreach ($tcp in $false,$true) {
            $expected = Invoke-DnsQuery 15653 $rewrite.Domain $rewrite.Type $source -Tcp:$tcp
            if (!$expected.Contains($rewrite.Record)) { throw "Reference did not produce the rewrite for $($rewrite.Domain): $expected" }
            [pscustomobject]@{Stage=if ($tcp) {'Rewrite TCP'} else {'Rewrite UDP'};
                Domain=$rewrite.Domain;Type=$rewrite.Type;Source=$source;AdGuard=$expected;
                Resolver=(Invoke-DnsQuery 15655 $rewrite.Domain $rewrite.Type $source -Tcp:$tcp)}
        }
    }
    $changed = $registrations | Where-Object Name -eq 'Living Room TV'
    $rename = @{name=$changed.Name;data=@{name='New Room Name';ids=$changed.Addresses;tags=@('device_phone');use_global_settings=$true}}
    Invoke-RestMethod 'http://127.0.0.1:15680/control/clients/update' -Method Post -ContentType 'application/json' -Body ($rename | ConvertTo-Json -Depth 4) | Out-Null
    $changed.Name = 'New Room Name'
    $changed.Tags = @('device_phone')
    $admin = 'http://127.0.0.1:15681'
    $post = @{Method='Post';Headers=@{'X-Dns-Admin'='1'};ContentType='application/json'}
    $credentials = @{code=(Get-Content -Raw (Join-Path $resolverData 'setup-code.txt'));
        password='temporary parity password'}
    Invoke-RestMethod "$admin/api/setup" @post -Body ($credentials | ConvertTo-Json) -SessionVariable session | Out-Null
    Invoke-RestMethod "$admin/api/login" @post -Body (@{password=$credentials.password} | ConvertTo-Json) -SessionVariable secondSession | Out-Null
    Invoke-RestMethod "$admin/api/config" -WebSession $session | Out-Null
    Invoke-RestMethod "$admin/api/config" -WebSession $secondSession | Out-Null
    Invoke-RestMethod "$admin/api/logout" @post -Body '{}' -WebSession $secondSession | Out-Null
    $loggedOut = Invoke-WebRequest "$admin/api/config" -WebSession $secondSession -SkipHttpErrorCheck
    if ($loggedOut.StatusCode -ne 401) { throw 'The signed-out browser still has access.' }
    $referenceTags = (Invoke-RestMethod 'http://127.0.0.1:15680/control/clients').supported_tags
    $resolverTags = (Invoke-RestMethod "$admin/api/config" -WebSession $session).supportedTags
    if (Compare-Object $referenceTags $resolverTags -CaseSensitive) { throw 'The built-in client tag lists differ.' }
    $listUrl = "$admin/api/filter-lists"
    $checkUrl = "$admin/api/domain-check"
    $probe = @{domain='block-answer.parity.example';client='127.0.0.1';type=1}
    $beforeProbe = (Invoke-RestMethod "$admin/api/queries" -WebSession $session).queries[0].time
    $unauthorized = Invoke-WebRequest $checkUrl @post -Body ($probe | ConvertTo-Json) -SkipHttpErrorCheck
    if ($unauthorized.StatusCode -ne 401) { throw 'An unauthenticated domain check was accepted.' }
    function Invoke-DomainProbe([hashtable]$Probe) {
        $probeClient = [Net.Http.HttpClient]::new()
        try {
            $probeClient.DefaultRequestHeaders.Add('X-Dns-Admin','1')
            $probeClient.DefaultRequestHeaders.Add('Cookie',$session.Cookies.GetCookieHeader([uri]$admin))
            $payload = [Net.Http.StringContent]::new(($Probe | ConvertTo-Json),[Text.Encoding]::UTF8,'application/json')
            $reply = $probeClient.PostAsync($checkUrl,$payload)
            while (!$reply.IsCompleted) {
                $null = Invoke-SyntheticUpstream
                Start-Sleep -Milliseconds 5
            }
            $response = $reply.GetAwaiter().GetResult()
            $null = $response.EnsureSuccessStatusCode()
            return $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
        } finally { $probeClient.Dispose() }
    }
    $checked = Invoke-DomainProbe $probe
    if ($checked.responseCode -ne 3 -or $checked.answers -ne 0 -or
        $checked.query.reason.answer -cne 'blocked-target.parity.example' -or $checked.query.reason.answerType -cne 'CNAME') {
        throw 'The domain check did not report the upstream answer that triggered a block.'
    }
    $probe.client = '127.0.0.5'
    $checked = Invoke-DomainProbe $probe
    $afterProbe = (Invoke-RestMethod "$admin/api/queries" -WebSession $session).queries
    if ($checked.responseCode -ne 0 -or $checked.answers -ne 1 -or $checked.query.clientName -cne 'Rules bypassed' -or
        !$checked.query.dashboardCheck -or !$afterProbe[0].dashboardCheck -or !$afterProbe[1].dashboardCheck -or
        $afterProbe[0].clientName -cne 'Rules bypassed' -or $afterProbe[1].reason.answer -cne 'blocked-target.parity.example' -or
        $afterProbe[2].dashboardCheck -or $afterProbe[2].time -ne $beforeProbe) {
        throw 'Domain checks did not record exactly one labeled entry per selected client.'
    }
    $scheduleUrl = "$listUrl/schedule"
    $invalid = Invoke-WebRequest $scheduleUrl @post -Body '{"hours":169}' -WebSession $session -SkipHttpErrorCheck
    if ($invalid.StatusCode -ne 400) { throw 'An invalid refresh interval was accepted.' }
    Invoke-RestMethod $scheduleUrl @post -Body '{"hours":1}' -WebSession $session | Out-Null
    for ($attempt=0; $attempt -lt 250; $attempt++) {
        $scheduled = Invoke-RestMethod "$admin/api/config" -WebSession $session
        if (!$scheduled.listsBusy -and ($scheduled.lists | Where-Object id -eq $blockListId).error) { break }
        Start-Sleep -Milliseconds 100
    }
    $scheduleData = Get-Content -Raw (Join-Path $resolverData 'state.json') | ConvertFrom-Json
    $scheduledList = $scheduleData.lists | Where-Object id -eq $blockListId
    if ($attempt -ge 250 -or $scheduled.listRefreshHours -ne 1 -or $scheduleData.listRefreshHours -ne 1 -or
        !$scheduledList.lastAttempt -or !$scheduledList.updated -or !$scheduledList.rules.Contains('list-only.parity.example') -or
        ($scheduleData.lists | Where-Object id -eq $allowListId).lastAttempt) {
        throw 'Scheduled refresh did not select the overdue list and retain its last good copy.'
    }
    Invoke-RestMethod $scheduleUrl @post -Body '{"hours":0}' -WebSession $session | Out-Null
    $unauthorized = Invoke-WebRequest $listUrl @post -Body '{"action":"add","url":"https://127.0.0.1:1/new.txt"}' -SkipHttpErrorCheck
    if ($unauthorized.StatusCode -ne 401) { throw 'An unauthenticated list mutation was accepted.' }
    $invalid = Invoke-WebRequest $listUrl @post -Body '{"action":"add","url":"http://127.0.0.1:1/new.txt"}' -WebSession $session -SkipHttpErrorCheck
    if ($invalid.StatusCode -ne 400) { throw 'An HTTP list URL was accepted.' }
    function Invoke-ListChange([hashtable]$Change) {
        Invoke-RestMethod $listUrl @post -Body ($Change | ConvertTo-Json) -WebSession $session | Out-Null
        for ($attempt=0; $attempt -lt 250; $attempt++) {
            $listState = Invoke-RestMethod "$admin/api/config" -WebSession $session
            if (!$listState.listsBusy) {
                if ($listState.listError) { throw $listState.listError }
                return $listState
            }
            Start-Sleep -Milliseconds 100
        }
        throw 'The list update did not finish.'
    }
    $domain = 'list-only.parity.example'
    $before = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
    if ($before -notmatch '^3/') { throw 'The seeded blocklist did not apply.' }
    function Get-QueryDetails([string]$Domain, [string]$Source) {
        $log = Invoke-RestMethod "$admin/api/queries" -WebSession $session
        return $log.queries | Where-Object { $_.domain -eq $Domain -and $_.client -eq $Source } | Select-Object -First 1
    }
    foreach ($case in @(
        @{Domain=$domain;Type=1;Decision='Blocked';Origin='https://127.0.0.1:1/block.txt';Rule='||list-only.parity.example^'},
        @{Domain='allowlist-block.parity.example';Type=1;Decision='Allowed';Origin='https://127.0.0.1:1/allow.txt';Rule='allowlist-block.parity.example'},
        @{Domain='downloaded-allow-only.parity.example';Type=1;Decision='Allowed';Origin='https://127.0.0.1:1/allow.txt';Rule='downloaded-allow-only.parity.example'},
        @{Domain='allowed.blocked.parity.example';Type=1;Decision='Allowed';Origin='Custom rules';Rule='@@||allowed.blocked.parity.example^'},
        @{Domain='named-range.parity.example';Type=1;Decision='Blocked';Origin='Custom rules';Rule='||named-range.parity.example^$client=''Work Group'''},
        @{Domain='block-answer.parity.example';Type=1;Decision='Blocked by upstream answer';Origin='Custom rules';
            Rule='||blocked-target.parity.example^';Answer='blocked-target.parity.example';AnswerType='CNAME'},
        @{Domain='block-ipv4.parity.example';Type=1;Decision='Blocked by upstream answer';Origin='Custom rules';
            Rule='||192.0.2.77^';Answer='192.0.2.77';AnswerType='IPv4 address'},
        @{Domain='hint-v6.parity.example';Type=65;Decision='Blocked by upstream answer';Origin='Custom rules';
            Rule='||2001:db8::77^';Answer='2001:db8::77';AnswerType='HTTPS IPv6 hint'},
        @{Domain='rewrite.parity.example';Type=1;Decision='Rewritten';Origin='Custom rules';Rule='||rewrite.parity.example^$dnsrewrite=192.0.2.44'},
        @{Domain='youtube.com';Type=1;Client=$serviceSources.youtube;Decision='Blocked service';Origin='Blocked service: YouTube'},
        @{Domain='blocked.parity.example';Type=1;Client='127.0.0.5';Decision='Forwarded';Origin='Client bypasses DNS filter rules'}
    )) {
        $source = $case.Client ?? '127.0.0.1'
        $null = Invoke-DnsQuery 15655 $case.Domain $case.Type $source
        $query = Get-QueryDetails $case.Domain $source
        if ($query.decision -cne $case.Decision -or $query.reason.source -cne $case.Origin -or
            ($case.Rule -and $query.reason.rule -cne $case.Rule) -or
            ($case.Answer -and ($query.reason.answer -cne $case.Answer -or $query.reason.answerType -cne $case.AnswerType))) {
            throw "Incorrect query details for $($case.Domain): $($query | ConvertTo-Json -Compress)"
        }
    }
    $beforeLists = (Invoke-RestMethod "$admin/api/config" -WebSession $session).lists
    $beforeBlock = $beforeLists | Where-Object id -eq $blockListId
    $listState = Invoke-ListChange @{action='refresh';id=$blockListId}
    $block = $listState.lists | Where-Object id -eq $blockListId
    $allow = $listState.lists | Where-Object id -eq $allowListId
    $failureLog = Get-Content -Raw (Join-Path $resolverData 'filter-list-error.log')
    if ($failureLog -notmatch 'SocketException' -or $failureLog -notmatch [regex]::Escape($blockListId.ToString())) {
        throw 'The list refresh log did not record the inner exception and list identifier.'
    }
    $logResponse = Invoke-WebRequest "$listUrl/log" -WebSession $session
    $privateLog = Invoke-WebRequest "$listUrl/log" -SkipHttpErrorCheck
    if ($logResponse.Content -cne $failureLog -or $privateLog.StatusCode -ne 401) {
        throw 'The dashboard refresh log differed from disk or was accessible without sign-in.'
    }
    if (!$block.error -or $block.updated -ne $beforeBlock.updated -or !$allow -or $allow.error -or
        (Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable) -notmatch '^3/') {
        throw 'A failed refresh did not preserve the last good copy and the other list.'
    }
    $listState = Invoke-ListChange @{action='add';url='https://127.0.0.1:1/new.txt';allowlist=$true}
    $newList = $listState.lists | Where-Object url -eq 'https://127.0.0.1:1/new.txt'
    if (!$newList.error -or $newList.updated -or !$newList.allowlist) {
        throw 'A failed first download was not reported on its row.'
    }
    $null = Invoke-ListChange @{action='disable';id=$blockListId}
    if ((Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable) -notmatch '^0/') { throw 'Disabling a list did not take effect.' }
    $null = Invoke-ListChange @{action='enable';id=$blockListId}
    if ((Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable) -notmatch '^3/') { throw 'Re-enabling a list did not take effect.' }
    $settings = (Invoke-RestMethod "$admin/api/config" -WebSession $session).settings
    $settings.customRules += "`n! settings save without refresh"
    Invoke-RestMethod "$admin/api/config" @post -Body ($settings | ConvertTo-Json -Depth 6) -WebSession $session | Out-Null
    for ($attempt=0; $attempt -lt 40; $attempt++) {
        $listState = Invoke-RestMethod "$admin/api/config" -WebSession $session
        if ($listState.settings.customRules -eq $settings.customRules) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($attempt -ge 40 -or $listState.lists.Count -ne 3 -or
        (Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable) -notmatch '^3/') {
        throw 'Saving settings interfered with the filter lists.'
    }
    foreach ($id in $blockListId,$allowListId,$newList.id) {
        $listState = Invoke-ListChange @{action='remove';id=$id}
    }
    $savedLists = (Get-Content -Raw (Join-Path $resolverData 'state.json') | ConvertFrom-Json).lists
    if ($listState.lists.Count -ne 0 -or $savedLists.Count -ne 0) { throw 'List removal did not persist.' }
    $edit = @{upstream='127.0.0.1:15654';customRules=($rules -join [Environment]::NewLine);
        clients=$registrations;globalServicePolicy=$globalServicePolicy;safeSearchProviders=$safeSearchProviders}
    Invoke-RestMethod "$admin/api/config" @post -Body ($edit | ConvertTo-Json -Depth 5) -WebSession $session | Out-Null
    for ($attempt=0; $attempt -lt 40; $attempt++) {
        $configStatus = Invoke-RestMethod "$admin/api/config" -WebSession $session
        if ($configStatus.status.message -eq 'Applied' -and
            ($configStatus.settings.clients | Where-Object name -eq 'New Room Name')) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($attempt -ge 40) { throw 'Named client rename did not apply.' }
    foreach ($name in 'named-exact','named-renamed','tag-tv','tag-new') {
        $domain = "$name.parity.example"
        $results += [pscustomobject]@{Stage='After rename';Domain=$domain;Type=1;Source='127.0.0.2';
            AdGuard=(Invoke-DnsQuery 15653 $domain 1 '127.0.0.2');Resolver=(Invoke-DnsQuery 15655 $domain 1 '127.0.0.2')}
    }
    $edit.globalServicePolicy = @{Services=@('Steam');TimeZone='UTC';
        Pauses=@(0..6 | ForEach-Object { @{Day=$_;Start=0;End=1440} })}
    Invoke-RestMethod "$admin/api/config" @post -Body ($edit | ConvertTo-Json -Depth 6) -WebSession $session | Out-Null
    for ($attempt=0; $attempt -lt 40; $attempt++) {
        $configStatus = Invoke-RestMethod "$admin/api/config" -WebSession $session
        if ($configStatus.status.message -eq 'Applied' -and $configStatus.settings.globalServicePolicy.pauses.Count -eq 7) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($attempt -ge 40) { throw 'Network-wide pause did not apply.' }
    foreach ($source in '127.0.0.3','127.0.1.1') {
        if (!(Invoke-DnsQuery 15655 'store.steampowered.com' 1 $source).StartsWith('0/')) {
            throw "Network-wide pause did not allow Steam for $source."
        }
    }
    if (!(Invoke-DnsQuery 15655 'youtube.com' 1 '127.0.0.2').StartsWith('3/')) {
        throw 'Network-wide pause changed a custom policy.'
    }
    $saved = (Get-Content -Raw (Join-Path $resolverData 'state.json') | ConvertFrom-Json).settings
    if ($saved.globalServicePolicy.pauses.Count -ne 7 -or
        !($saved.clients | Where-Object name -eq 'Inherits services').useGlobalServices -or
        ($saved.clients | Where-Object name -eq 'Services off').useGlobalServices) {
        throw 'Network-wide schedule or client choices were not saved.'
    }
    $modeCases = @(
        @{Domain='blocked.parity.example';Type=1},
        @{Domain='blocked.parity.example';Type=28},
        @{Domain='blocked.parity.example';Type=65},
        @{Domain='blocked.parity.example';Type=16},
        @{Domain='youtube.com';Type=1;Source=$serviceSources.youtube},
        @{Domain='youtube.com';Type=28;Source=$serviceSources.youtube},
        @{Domain='youtube.com';Type=65;Source=$serviceSources.youtube},
        @{Domain='youtube.com';Type=16;Source=$serviceSources.youtube},
        @{Domain='negative.parity.example';Type=1},
        @{Domain='block-ipv4.parity.example';Type=1},
        @{Domain='block-ipv6.parity.example';Type=28},
        @{Domain='hint-v4.parity.example';Type=65}
    )
    $edit.blocking = @{mode='custom_ip';ttl=37;ipv4='2001:db8::55';ipv6='192.0.2.55'}
    $invalid = Invoke-WebRequest "$admin/api/config" @post -Body ($edit | ConvertTo-Json -Depth 6) -WebSession $session -SkipHttpErrorCheck
    if ($invalid.StatusCode -ne 400) { throw 'Invalid blocking IP address families were accepted.' }
    foreach ($mode in 'nxdomain','refused','null_ip','default','custom_ip') {
        $edit.blocking = @{mode=$mode;ttl=37;ipv4='192.0.2.55';ipv6='2001:db8::55'}
        Invoke-RestMethod "$admin/api/config" @post -Body ($edit | ConvertTo-Json -Depth 6) -WebSession $session | Out-Null
        $referenceEdit = @{blocking_mode=$mode;blocking_ipv4=$edit.blocking.ipv4;blocking_ipv6=$edit.blocking.ipv6;
            blocked_response_ttl=$edit.blocking.ttl}
        Invoke-RestMethod 'http://127.0.0.1:15680/control/dns_config' -Method Post -ContentType 'application/json' -Body ($referenceEdit | ConvertTo-Json) | Out-Null
        for ($attempt=0; $attempt -lt 40; $attempt++) {
            $configStatus = Invoke-RestMethod "$admin/api/config" -WebSession $session
            if ($configStatus.status.message -eq 'Applied' -and $configStatus.settings.blocking.mode -ceq $mode -and
                $configStatus.settings.blocking.ttl -eq 37) { break }
            Start-Sleep -Milliseconds 100
        }
        if ($attempt -ge 40) { throw "Blocking response settings did not apply: $mode" }
        $cases = $modeCases + @(@{Domain='hosts-address.parity.example';Type=1},@{Domain='hosts-address.parity.example';Type=28})
        if ($mode -eq 'default') {
            $cases += @(
                @{Domain='hosts-address.parity.example';Type=65},
                @{Domain='hosts-address.parity.example';Type=16},
                @{Domain='hosts-second.parity.example';Type=1},
                @{Domain='hosts-second.parity.example';Type=28},
                @{Domain='hosts-v6-only.parity.example';Type=1},
                @{Domain='hosts-v6-only.parity.example';Type=28},
                @{Domain='Hosts-Address.parity.example';Type=1},
                @{Domain='child.hosts-address.parity.example';Type=1},
                @{Domain='hosts-exempt.parity.example';Type=1},
                @{Domain='hosts-rewrite.parity.example';Type=1;RewriteAddress='192.0.2.34'},
                @{Domain='hosts-overlap.parity.example';Type=1},
                @{Domain='hosts-important.parity.example';Type=1},
                @{Domain='hosts-target-answer.parity.example';Type=1}
            )
        }
        if ($mode -eq 'custom_ip') {
            $cases += @(
                @{Domain='rewrite.parity.example';Type=1},
                @{Domain='rewrite.parity.example';Type=28},
                @{Domain='rewrite-txt.parity.example';Type=16},
                @{Domain='rewrite-mx.parity.example';Type=15},
                @{Domain='_rewrite._tcp.parity.example';Type=33},
                @{Domain='7.113.0.203.in-addr.arpa';Type=12},
                @{Domain='rewrite-https.parity.example';Type=65},
                @{Domain='rewrite-svcb.parity.example';Type=64},
                @{Domain='alias-full.parity.example';Type=1},
                @{Domain='alias-full.parity.example';Type=28},
                @{Domain='alias-full.parity.example';Type=5},
                @{Domain='alias-chain.parity.example';Type=1},
                @{Domain='hint-rewrite.parity.example';Type=65},
                @{Domain='empty.parity.example';Type=1},
                @{Domain='servfail.parity.example';Type=1},
                @{Domain='servfail-full.parity.example';Type=1},
                @{Domain='refused.parity.example';Type=1}
            )
        }
        foreach ($case in $cases) {
            $source = if ($case.Source) { $case.Source } else { '127.0.0.1' }
            foreach ($transport in 'UDP','TCP') {
                $tcp = $transport -eq 'TCP'
                $referenceResult = Invoke-DnsQuery 15653 $case.Domain $case.Type $source -Tcp:$tcp -Authority
                $resolverResult = Invoke-DnsQuery 15655 $case.Domain $case.Type $source -Tcp:$tcp -Authority
                if ($case.RewriteAddress) {
                    $owner = $case.Domain
                    $address = $case.RewriteAddress
                    if ($referenceResult -cne "0/${owner}:1:37=$address/-" -or
                        $resolverResult -cne $referenceResult) {
                        throw "The explicit rewrite did not override the hosts entry over $transport."
                    }
                }
                $results += [pscustomobject]@{Stage="Blocking $mode $transport";Domain=$case.Domain;Type=$case.Type;Source=$source;
                    AdGuard=$referenceResult;Resolver=$resolverResult}
            }
        }
        $domain = 'block-ipv4.parity.example'
        $expected = ($results.Where({$_.Stage -eq "Blocking $mode UDP" -and $_.Domain -eq $domain})[0].Resolver).Split('/')
        $expected[2] = '-'
        $null = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
        $cached = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable -Authority
        if ($cached -cne ($expected -join '/')) { throw "Cached upstream block differs for ${mode}: $cached" }
    }
    $saved = (Get-Content -Raw (Join-Path $resolverData 'state.json') | ConvertFrom-Json).settings
    if ($saved.blocking.Mode -cne 'custom_ip' -or $saved.blocking.Ttl -ne 37 -or
        $saved.blocking.Ipv4 -cne '192.0.2.55' -or $saved.blocking.Ipv6 -cne '2001:db8::55') {
        throw 'Blocking response settings were not saved.'
    }
    if (-not ($saved.clients | Where-Object { $_.name -eq 'Rules bypassed' -and $_.bypassFilterRules })) {
        throw 'The client filtering setting was not saved.'
    }
    if ($saved.safeSearchProviders.Count -ne 7 -or
        ($saved.clients | Where-Object name -eq 'Rules bypassed').safeSearchProviders.Count -ne 2 -or
        $null -eq ($saved.clients | Where-Object name -eq 'Services off').safeSearchProviders) {
        throw 'The Safe Search settings were not saved.'
    }
    foreach ($case in @(
        @{Domain='www.bing.com';Type=1}, @{Domain='duckduckgo.com';Type=1},
        @{Domain='www.ecosia.org';Type=1}, @{Domain='www.google.com';Type=1},
        @{Domain='pixabay.com';Type=1}, @{Domain='www.yandex.ru';Type=1},
        @{Domain='www.yandex.ru';Type=28}, @{Domain='www.yandex.ru';Type=65},
        @{Domain='www.youtube.com';Type=1}, @{Domain='www.google.co.uk';Type=28},
        @{Domain='www.google.com';Type=65}, @{Domain='www.google.com';Type=16},
        @{Domain='www.google.com.other.example';Type=1},
        @{Domain='www.google.ca';Type=1}, @{Domain='edgeservices.bing.com';Type=1},
        @{Domain='start.duckduckgo.com';Type=1},
        @{Domain='www.bing.com';Type=1;Source='127.0.0.4'},
        @{Domain='www.bing.com';Type=1;Source='127.0.0.5'},
        @{Domain='www.google.com';Type=1;Source='127.0.0.5'},
        @{Domain='www.youtube.com';Type=1;Source='127.0.0.5'}
    )) {
        $source = $case.Source ?? '127.0.0.1'
        foreach ($transport in 'UDP','TCP') {
            $tcp = $transport -eq 'TCP'
            $results += [pscustomobject]@{Stage="Safe Search $transport";Domain=$case.Domain;Type=$case.Type;Source=$source;
                AdGuard=(Invoke-DnsQuery 15653 $case.Domain $case.Type $source -Tcp:$tcp);
                Resolver=(Invoke-DnsQuery 15655 $case.Domain $case.Type $source -Tcp:$tcp)}
        }
    }
    foreach ($domain in 'blocked.parity.example','important.parity.example','block-ipv4.parity.example',
        'rewrite.parity.example','alias-full.parity.example','youtube.com') {
        foreach ($transport in 'UDP','TCP') {
            $tcp = $transport -eq 'TCP'
            $source = '127.0.0.5'
            $results += [pscustomobject]@{Stage="Client rules bypassed $transport";Domain=$domain;Type=1;Source=$source;
                AdGuard=(Invoke-DnsQuery 15653 $domain 1 $source -Tcp:$tcp);
                Resolver=(Invoke-DnsQuery 15655 $domain 1 $source -Tcp:$tcp)}
        }
    }
    $domain = 'block-ipv4.parity.example'
    $bypassed = Invoke-DnsQuery 15655 $domain 1 '127.0.0.5' -Cacheable
    $filtered = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
    if ($bypassed -notmatch '=192\.0\.2\.77/-$' -or $filtered -cne "0/${domain}:1:37=192.0.2.55/-") {
        throw "Clients received incorrect answers from the shared DNS cache: $bypassed, $filtered"
    }
    $pauseUrl = "$admin/api/filtering-pause"
    $referencePause = 'http://127.0.0.1:15680/control/protection'
    $unauthorized = Invoke-WebRequest $pauseUrl @post -Body '{"seconds":300}' -SkipHttpErrorCheck
    if ($unauthorized.StatusCode -ne 401) { throw 'Unauthenticated filtering pause was accepted.' }
    $invalid = Invoke-WebRequest $pauseUrl @post -Body '{"seconds":301}' -WebSession $session -SkipHttpErrorCheck
    if ($invalid.StatusCode -ne 400) { throw 'A filtering pause over 300 seconds was accepted.' }
    Invoke-RestMethod $pauseUrl @post -Body '{"seconds":300}' -WebSession $session | Out-Null
    $state = Invoke-RestMethod "$admin/api/config" -WebSession $session
    if ($state.filteringPauseSeconds -notin 299,300) { throw 'The filtering pause was not visible in the dashboard state.' }
    Invoke-RestMethod $referencePause -Method Post -ContentType 'application/json' -Body '{"enabled":false,"duration":300000}' | Out-Null
    foreach ($case in @(
        @{Domain='blocked.parity.example';Source='127.0.0.1'},
        @{Domain='important.parity.example';Source='127.0.0.1'},
        @{Domain='youtube.com';Source=$serviceSources.youtube},
        @{Domain='block-ipv4.parity.example';Source='127.0.0.1'},
        @{Domain='rewrite.parity.example';Source='127.0.0.1'},
        @{Domain='alias-full.parity.example';Source='127.0.0.1'},
        @{Domain='negative.parity.example';Source='127.0.0.1'},
        @{Domain='www.google.com';Source='127.0.0.1'}
    )) {
        foreach ($transport in 'UDP','TCP') {
            $tcp = $transport -eq 'TCP'
            $results += [pscustomobject]@{Stage="Filtering paused $transport";Domain=$case.Domain;Type=1;Source=$case.Source;
                AdGuard=(Invoke-DnsQuery 15653 $case.Domain 1 $case.Source -Tcp:$tcp);
                Resolver=(Invoke-DnsQuery 15655 $case.Domain 1 $case.Source -Tcp:$tcp)}
        }
    }
    $domain = 'block-ipv4.parity.example'
    $cached = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
    if ($cached -notmatch '=192\.0\.2\.77/-$') { throw "The pause did not restore the cached upstream answer: $cached" }
    Invoke-RestMethod $pauseUrl @post -Body '{"seconds":0}' -WebSession $session | Out-Null
    Invoke-RestMethod $referencePause -Method Post -ContentType 'application/json' -Body '{"enabled":true}' | Out-Null
    $cached = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
    if ($cached -cne "0/${domain}:1:37=192.0.2.55/-") { throw "The cached upstream answer bypassed filtering after resume: $cached" }
    Invoke-RestMethod $pauseUrl @post -Body '{"seconds":2}' -WebSession $session | Out-Null
    $domain = 'blocked.parity.example'
    $unfiltered = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1'
    if ($unfiltered -cne "0/${domain}:1:60=192.0.2.1/$domain") { throw 'The timed pause did not take effect.' }
    Start-Sleep -Milliseconds 2200
    $state = Invoke-RestMethod "$admin/api/config" -WebSession $session
    $afterExpiry = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1'
    if ($state.filteringPauseSeconds -ne 0 -or $afterExpiry -cne "0/${domain}:1:37=192.0.2.55/-") {
        throw 'Filtering did not resume automatically.'
    }
    $rewriteUrl = "$admin/api/rewrites"
    $rewrite = @{hostname='rewrite.parity.example';destination='192.0.2.144'}
    $body = @{after=$rewrite} | ConvertTo-Json
    $unauthorized = Invoke-WebRequest $rewriteUrl @post -Body $body -SkipHttpErrorCheck
    if ($unauthorized.StatusCode -ne 401) { throw 'An unauthenticated rewrite was accepted.' }
    $referenceRewrites = 'http://127.0.0.1:15680/control/rewrite'
    foreach ($entry in @($rewrite,
        @{hostname='dashboard-v6.parity.example';destination='2001:db8::144'},
        @{hostname='dashboard-alias.parity.example';destination='dashboard-target.parity.example'})) {
        Invoke-RestMethod "$referenceRewrites/add" -Method Post -ContentType 'application/json' -Body (
            @{domain=$entry.hostname;answer=$entry.destination} | ConvertTo-Json) | Out-Null
        Invoke-RestMethod $rewriteUrl @post -Body (@{after=$entry} | ConvertTo-Json) -WebSession $session | Out-Null
    }
    $changed = @{hostname=$rewrite.hostname;destination='192.0.2.145'}
    Invoke-RestMethod "$referenceRewrites/update" -Method Put -ContentType 'application/json' -Body (
        @{target=@{domain=$rewrite.hostname;answer=$rewrite.destination};
            update=@{domain=$changed.hostname;answer=$changed.destination}} | ConvertTo-Json) | Out-Null
    Invoke-RestMethod $rewriteUrl @post -Body (@{before=$rewrite;after=$changed} | ConvertTo-Json) -WebSession $session | Out-Null
    $stale = Invoke-WebRequest $rewriteUrl @post -Body (@{before=$rewrite} | ConvertTo-Json) -WebSession $session -SkipHttpErrorCheck
    if ($stale.StatusCode -ne 409) { throw 'A stale rewrite deletion was accepted.' }
    $state = Invoke-RestMethod "$admin/api/config" -WebSession $session
    $saved = Get-Content -Raw (Join-Path $resolverData 'state.json') | ConvertFrom-Json
    if ($state.rewrites.Count -ne 3 -or $saved.rewrites.Count -ne 3 -or $state.status.message -ne 'Applied') {
        throw 'Rewrites were not persisted independently of list refresh.'
    }
    foreach ($case in @(
        @{Domain=$changed.hostname;Type=1;Source='127.0.0.1'},
        @{Domain=$changed.hostname;Type=1;Source='127.0.0.5'},
        @{Domain='dashboard-v6.parity.example';Type=28;Source='127.0.0.1'},
        @{Domain='dashboard-alias.parity.example';Type=1;Source='127.0.0.1'}
    )) {
        foreach ($transport in 'UDP','TCP') {
            $tcp = $transport -eq 'TCP'
            $results += [pscustomobject]@{Stage="Dashboard rewrites $transport";Domain=$case.Domain;Type=$case.Type;Source=$case.Source;
                AdGuard=(Invoke-DnsQuery 15653 $case.Domain $case.Type $case.Source -Tcp:$tcp);
                Resolver=(Invoke-DnsQuery 15655 $case.Domain $case.Type $case.Source -Tcp:$tcp)}
        }
    }
    $result = Invoke-DnsQuery 15655 $changed.hostname 1 '127.0.0.1'
    if ($result -notmatch '=192\.0\.2\.145/-$') { throw 'The dashboard rewrite did not override the custom rule.' }
    Invoke-RestMethod $rewriteUrl @post -Body (@{before=$changed} | ConvertTo-Json) -WebSession $session | Out-Null
    $result = Invoke-DnsQuery 15655 $changed.hostname 1 '127.0.0.1'
    $original = ($results | Where-Object { $_.Domain -eq $changed.hostname -and $_.Stage -eq 'Filtering paused UDP' })[0].Resolver
    if ($result -cne $original) { throw 'Deleting the dashboard rewrite did not restore the custom rule.' }
    $invalidRewrite = Invoke-WebRequest $rewriteUrl @post -WebSession $session -SkipHttpErrorCheck -Body (
        @{after=@{hostname='bad.*.parity.example';destination='192.0.2.201'}} | ConvertTo-Json)
    if ($invalidRewrite.StatusCode -ne 400) { throw 'A wildcard outside the first label was accepted.' }
    foreach ($entry in @(
        @{hostname='*.wild-local.parity.example';destination='192.0.2.201'},
        @{hostname='*.lab.wild-local.parity.example';destination='192.0.2.202'},
        @{hostname='nas.wild-local.parity.example';destination='192.0.2.203'},
        @{hostname='*.wild-local.parity.example';destination='2001:db8::201'},
        @{hostname='*.alias-local.parity.example';destination='target.alias-local.parity.example'}
    )) {
        Invoke-RestMethod "$referenceRewrites/add" -Method Post -ContentType 'application/json' -Body (
            @{domain=$entry.hostname;answer=$entry.destination} | ConvertTo-Json) | Out-Null
        Invoke-RestMethod $rewriteUrl @post -Body (@{after=$entry} | ConvertTo-Json) -WebSession $session | Out-Null
    }
    foreach ($case in @(
        @{Domain='tv.wild-local.parity.example';Type=1;Expected='192.0.2.201'},
        @{Domain='deep.tv.wild-local.parity.example';Type=1;Expected='192.0.2.201'},
        @{Domain='tv.lab.wild-local.parity.example';Type=1;Expected='192.0.2.202'},
        @{Domain='nas.wild-local.parity.example';Type=1;Expected='192.0.2.203'},
        @{Domain='tv.wild-local.parity.example';Type=28;Expected='2001:db8::201'},
        @{Domain='wild-local.parity.example';Type=1;Expected='192.0.2.1'},
        @{Domain='notwild-local.parity.example';Type=1;Expected='192.0.2.1'},
        @{Domain='tv.wild-local.parity.example';Type=1;Expected='192.0.2.1';Source='127.0.0.5'},
        @{Domain='tv.alias-local.parity.example';Type=1;Expected='target.alias-local.parity.example'},
        @{Domain='target.alias-local.parity.example';Type=1;Expected='192.0.2.1'}
    )) {
        $source = $case.Source ?? '127.0.0.1'
        foreach ($transport in 'UDP','TCP') {
            $tcp = $transport -eq 'TCP'
            $actual = Invoke-DnsQuery 15655 $case.Domain $case.Type $source -Tcp:$tcp
            if ($actual -notmatch ('=' + [regex]::Escape($case.Expected) + '[/,]')) {
                throw "Unexpected wildcard answer for $($case.Domain) over ${transport}: $actual"
            }
            $results += [pscustomobject]@{Stage="Wildcard local rewrites $transport";Domain=$case.Domain;Type=$case.Type;Source=$source;
                AdGuard=(Invoke-DnsQuery 15653 $case.Domain $case.Type $source -Tcp:$tcp);Resolver=$actual}
        }
    }
    $query = Get-QueryDetails 'dashboard-v6.parity.example' '127.0.0.1'
    if ($query.reason.source -cne 'DNS rewrites' -or
        $query.reason.rule -cne 'dashboard-v6.parity.example -> 2001:db8::144') {
        throw 'The local rewrite did not appear in query details.'
    }
    $edit.customRules = '||192.0.2.77^'
    Invoke-RestMethod "$admin/api/config" @post -Body ($edit | ConvertTo-Json -Depth 6) -WebSession $session | Out-Null
    for ($attempt=0; $attempt -lt 40; $attempt++) {
        $state = Invoke-RestMethod "$admin/api/config" -WebSession $session
        if ($state.settings.customRules -eq $edit.customRules -and $state.status.message -eq 'Applied') { break }
        Start-Sleep -Milliseconds 100
    }
    if ($attempt -ge 40) { throw 'The cache diagnostics fixture did not apply.' }
    $domain = 'block-ipv4.parity.example'
    $null = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
    $cached = Invoke-DnsQuery 15655 $domain 1 '127.0.0.1' -Cacheable
    $query = Get-QueryDetails $domain '127.0.0.1'
    if ($cached -notmatch '/-$' -or $query.reason.answer -cne '192.0.2.77' -or $query.reason.rule -cne '||192.0.2.77^') {
        throw 'The cached upstream block lost its query details.'
    }
    $native = @{Method='Post';Headers=@{Origin=$admin};ContentType='application/x-www-form-urlencoded'}
    $signInPage = Invoke-WebRequest "$admin/"
    if ($signInPage.Content -notmatch 'action="/dashboard/sign-in"' -or $signInPage.Content -match '<script>') {
        throw 'The server-rendered login page was not available with JavaScript off.'
    }
    $foreign = Invoke-WebRequest "$admin/dashboard/sign-in" -Method Post -ContentType 'application/x-www-form-urlencoded' `
        -Headers @{Origin='http://192.0.2.80'} -Body @{password=$credentials.password;initialize='0'} -SkipHttpErrorCheck
    if ($foreign.StatusCode -ne 403) { throw 'A cross-origin form submission was accepted.' }
    $overviewResponse = Invoke-WebRequest "$admin/dashboard/sign-in" @native -Body @{password=$credentials.password;initialize='0'} -SessionVariable browser
    if ($overviewResponse.Content -notmatch 'Recorded queries' -or $overviewResponse.Content -notmatch 'Check a domain') {
        throw 'Native form sign-in did not open the overview.'
    }
    foreach ($section in 'overview','queries','filtering','clients','settings') {
        $page = Invoke-WebRequest "$admin/dashboard/$section" -WebSession $browser
        if ($page.Content -notmatch ('href="/dashboard/' + $section + '"\s+aria-current="page"') -or
            $page.Content -notmatch 'href="/dashboard.css"') { throw "Dashboard navigation failed for $section." }
        if ($section -notin 'overview','queries' -and $page.Content -match '<script>') {
            throw "The $section page should work without scripts."
        }
    }
    $css = Invoke-WebRequest "$admin/dashboard.css"
    if ($css.Content -notmatch 'grid-template-areas' -or $css.Headers.'Content-Type' -notmatch 'text/css') {
        throw 'The embedded dashboard stylesheet was not served.'
    }
    $logPage = Invoke-WebRequest "$admin/dashboard/queries" -WebSession $browser
    if ($logPage.Content -notmatch '<summary>Blocked by upstream answer</summary>' -or
        $logPage.Content -notmatch '<code>192\.0\.2\.77</code>') { throw 'Query evidence was not rendered on the server.' }
    $null = Invoke-WebRequest "$admin/dashboard/filtering/rewrite" @native -WebSession $browser -Body @{
        operation='save';hostname='native-form.parity.example';destination='192.0.2.210'}
    $probePage = Invoke-WebRequest "$admin/dashboard/overview/check" @native -WebSession $browser -Body @{
        domain='native-form.parity.example';client='127.0.0.1';type='1'}
    if ($probePage.Content -notmatch 'Rewritten &middot; NOERROR' -or $probePage.Content -notmatch '192\.0\.2\.210' -or
        $probePage.Content -notmatch 'native-form\.parity\.example</span> <span class="tag">Dashboard check</span>') {
        throw 'The server-rendered domain check did not use the rewrite entered through the HTML form.'
    }
    $null = Invoke-WebRequest "$admin/dashboard/filtering/rewrite" @native -WebSession $browser -Body @{
        operation='delete';'previous-host'='native-form.parity.example';'previous-destination'='192.0.2.210'}
    $null = Invoke-WebRequest "$admin/dashboard/clients/save" @native -WebSession $browser -Body @{
        operation='save';name='Native client';addresses='127.0.1.22';'rules-mode'='bypass';'safe-mode'='custom';
        'service-mode'='custom';service='YouTube';timezone='UTC';'pause-1'='09:30-15:00'}
    $null = Invoke-WebRequest "$admin/dashboard/settings/save" @native -WebSession $browser -Body @{
        upstream='127.0.0.1:15654';mode='nxdomain';ttl='19';provider='Google'}
    for ($attempt=0; $attempt -lt 40; $attempt++) {
        $dashboardState = Invoke-RestMethod "$admin/api/config" -WebSession $browser
        if ($dashboardState.settings.blocking.ttl -eq 19) { break }
        Start-Sleep -Milliseconds 100
    }
    $nativeClient = $dashboardState.settings.clients | Where-Object name -eq 'Native client'
    if ($attempt -ge 40 -or !$nativeClient.bypassFilterRules -or $nativeClient.servicePolicy.pauses[0].start -ne 570 -or
        $dashboardState.settings.customRules -cne $edit.customRules) { throw 'A native settings save lost an unrelated setting.' }
    $logsPage = Invoke-WebRequest "$admin/dashboard/logs" -WebSession $browser
    $sampleTime = [DateTimeOffset]::new([DateTime]::Today.AddDays(-1).AddHours(23).AddMinutes(30))
    $fixture = @{time=$sampleTime.ToUniversalTime().ToString('O');action='Local date fixture';actor='Resolver';
        outcome='Error';detail='Previous evening';count=1} | ConvertTo-Json -Compress
    $fixture | Set-Content -LiteralPath (Join-Path $logDirectory 'service-20000101T0000000000000-localdate.jsonl') -Encoding ascii
    $dateLabel = $sampleTime.ToString('yyyy-MM-dd')
    $localPage = Invoke-WebRequest "$admin/dashboard/logs?kind=service&date=$dateLabel" -WebSession $browser
    $nextDate = $sampleTime.AddDays(1).ToString('yyyy-MM-dd')
    $nextPage = Invoke-WebRequest "$admin/dashboard/logs?kind=service&date=$nextDate" -WebSession $browser
    if ($localPage.Content -notmatch 'Show entries from this date' -or $localPage.Content -notmatch 'Local date fixture' -or
        $localPage.Content -notmatch '23:30:00' -or $nextPage.Content -match 'Local date fixture') {
        throw 'Log date filtering did not use the local calendar date for an existing UTC record.'
    }
    $overviewDiskPage = Invoke-WebRequest "$admin/dashboard/overview" -WebSession $browser
    if ($logsPage.Content -notmatch 'Configuration changes' -or $logsPage.Content -notmatch 'Turn on disk logging' -or
        $logsPage.Content -notmatch '<h2>Disk space</h2>' -or $logsPage.Content -notmatch '<dt>Binaries</dt>' -or
        $logsPage.Content -match 'conic-gradient\(|Low disk space\.' -or
        $overviewDiskPage.Content -match '<h2>Disk space</h2>' -or
        (Test-Path -LiteralPath $expiredLog) -or (Get-ChildItem -LiteralPath $logDirectory -Filter 'queries-*.jsonl')) {
        throw 'Logging defaults, retention, or disk usage panel did not apply.'
    }
    $auditFile = Get-ChildItem -LiteralPath $logDirectory -File -Filter 'audit-*.jsonl' | Select-Object -First 1
    $rawAudit = Get-Content -LiteralPath $auditFile.FullName -Raw
    if ($rawAudit -notmatch 'Administrator \(127\.0\.0\.1\)' -or $rawAudit -notmatch 'Before applying' -or
        $rawAudit -notmatch '"outcome":"Applied"' -or $rawAudit.Contains($credentials.password) -or $rawAudit.Contains($credentials.code)) {
        throw 'The audit log did not capture change details without exposing credentials.'
    }
    $download = Invoke-WebRequest "$admin/dashboard/logs/download?kind=audit&file=$($auditFile.Name)" -WebSession $browser
    if ([Text.Encoding]::UTF8.GetString($download.RawContentStream.ToArray()) -cne $rawAudit) {
        throw 'The dashboard did not download the audit log.'
    }
    $files = @(Get-ChildItem -LiteralPath $logDirectory -Filter 'audit-*.jsonl')
    $locks = @($files | ForEach-Object {
        [IO.File]::Open($_.FullName,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    })
    try {
        $refused = Invoke-WebRequest "$admin/dashboard/filtering/rules" @native -WebSession $browser -SkipHttpErrorCheck -Body @{rules='||must-not-apply.parity.example^'}
        if ($refused.StatusCode -ne 503 -or $refused.Content -notmatch 'audit log could not be written') {
            throw 'The dashboard accepted a change while the audit log was unavailable.'
        }
        $unchanged = Invoke-RestMethod "$admin/api/config" -WebSession $browser
        if ($unchanged.settings.customRules -cne $edit.customRules) { throw 'The unaudited setting took effect.' }
    } finally { foreach ($handle in $locks) { $handle.Dispose() } }
    $null = Invoke-WebRequest "$admin/dashboard/logs/query-logging" @native -WebSession $browser -Body @{enabled='1'}
    $null = Invoke-DnsQuery 15655 'logging-enabled.parity.example' 1 '127.0.0.1'
    for ($attempt=0; $attempt -lt 80; $attempt++) {
        $dnsLog = Get-ChildItem -LiteralPath $logDirectory -File -Filter 'queries-*.jsonl' | Select-Object -First 1
        if ($dnsLog -and (Get-Content -Raw -LiteralPath $dnsLog.FullName) -match 'logging-enabled\.parity\.example') { break }
        Start-Sleep -Milliseconds 100
    }
    if ($attempt -ge 80) { throw 'The background writer did not flush the enabled DNS query log.' }
    $null = Invoke-WebRequest "$admin/dashboard/logs/query-logging" @native -WebSession $browser -Body @{enabled='0'}
    $loggingOff = Get-Content -LiteralPath (Join-Path $resolverData 'state.json') -Raw | ConvertFrom-Json
    if ($loggingOff.queryLogging) { throw 'Disabling DNS query logging did not persist.' }
    $retention = Invoke-WebRequest "$admin/dashboard/logs/retention" @native -WebSession $browser -Body @{days='21'}
    $savedRetention = Get-Content -LiteralPath (Join-Path $resolverData 'state.json') -Raw | ConvertFrom-Json
    if ($savedRetention.logRetentionDays -ne 21 -or $retention.Content -notmatch 'expire after 21 days') {
        throw 'Changing log retention did not persist or appear on the dashboard.'
    }
    $null = Invoke-WebRequest "$admin/dashboard/sign-out" @native -WebSession $browser
    $activity = Invoke-WebRequest "$admin/dashboard/overview/activity" -WebSession $browser -SkipHttpErrorCheck
    if ($activity.StatusCode -ne 401) { throw 'A signed-out session could still see dashboard activity.' }
    $results | Format-Table
    $results | Export-Csv -NoTypeInformation (Join-Path $run 'results.csv')
    Write-Host "Results: $run"
    if ($results | Where-Object { $_.Stage -ne 'Rewrite badfilter extension' -and $_.AdGuard -ne $_.Resolver }) {
        throw 'Rule parity differs.'
    }
}
finally {
    $upstreamTcp.Stop()
    $upstream.Dispose()
    foreach ($process in $processes) {
        if (!$process.HasExited) { Stop-Process -Id $process.Id }
        $process.Dispose()
    }
}
