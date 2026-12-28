# cdnmatch 外部 IP 段索引

`sources_data.json.gz` 是 [projectdiscovery/cdncheck](https://github.com/projectdiscovery/cdncheck)
的 `sources_data.json`（CDN / WAF / 云厂商 IP 段索引）的 gzip 快照。

- 来源：`https://raw.githubusercontent.com/projectdiscovery/cdncheck/main/sources_data.json`
- 抓取时间：2026-12-28（上游 `main` 分支）
- 原始文件 sha256：`3a4b7b095ac69f657b727acea82184f79e67c162e94754fd2587fb77a21ec5ae`
- 压缩文件 sha256：`f0254ba0550d9c405de7ce36e69e1d0eaf7a8239424cfb803475cb78d9b71ec4`
- 许可：MIT（上游 LICENSE.md）。本仓只借用数据文件，不引入其代码或依赖；
  许可声明见仓根 NOTICE。
- 规模：125,089 条网段（IPv4 90,393 / IPv6 34,696），类别 cdn / waf / cloud / common。

## 更新

上游按厂商官方公布的网段定期重编索引。更新时重新下载并整体替换：

```sh
curl -sSL https://raw.githubusercontent.com/projectdiscovery/cdncheck/main/sources_data.json -o /tmp/sources_data.json
gzip -9 -n -c /tmp/sources_data.json > internal/recon/cdnmatch/data/sources_data.json.gz
go test ./internal/recon/cdnmatch/
```

`gzip -n` 不写时间戳，保证同样输入产出同样字节（可复现构建）。
加载入口是 `cdnmatch.LoadSourcesDataGZ`（整体替换，坏文件不替换旧索引）。
