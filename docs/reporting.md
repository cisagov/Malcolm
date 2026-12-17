# <a name="Reporting"></a>Reporting

- [Malcolm's Custom OpenSearch Dashboards Reporting Plugin](#ReportingMalcolm)
- [OpenSearch Dashboards Vanilla Reporting Plugin](#ReportingOpensearch)

## <a name="ReportingMalcolm"></a>Malcolm's Custom OpenSearch Dashboards Reports Plugin

The Reports plugin adds report building to OpenSearch Dashboards. Users assemble a report from visualizations that already exist on the system, add headings and commentary around them, preview it with pagination, and export it as an A4 PDF.

Reports are built from **templates**. A template is a saved, reusable definition of a report: its sections, their order and layout, and which visualizations go where. Once built, a template may be re-run against any time range or filter.

- [Opening the plugin](#opening-the-plugin)
- [Quick start](#quick-start)
- [Building a report](#building-a-report)
- [Filters and time range](#filters-and-time-range)
- [Preview and page breaks](#preview-and-page-breaks)
- [Exporting a PDF](#exporting-a-pdf)
- [Sharing templates](#sharing-templates)
- [Worked example: VADR Network Analysis Report](#worked-example-vadr-network-analysis-report)
- [Troubleshooting](#troubleshooting)
- [Where templates are stored](#where-templates-are-stored)
- [Reference: template JSON](#reference-template-json)
- [For developers](#for-developers)

---

### Opening the plugin

Open Dashboards and select **Reports** from the navigation sidebar. If [role-based access control](authsetup.md#AuthKeycloakRBAC) is in use, the user account must have permissions for OpenSearch Dashboards.

---

### Quick start

1. Click **New Template**, enter a name, and confirm.
2. The plugin opens in **Builder** mode with an empty report. Sections are added with the four buttons at the bottom: **Text**, **Visualization**, **Image** and **Page Break**.
3. Click **Visualization**, then search for a saved visualization by title in the section's dropdown and select it.
4. Click **Text** and move the new section above the visualization to provide a heading or a paragraph of commentary.
5. Set the time range with the date picker at the top right. The preview refreshes.
6. Click **Save**, then **Export PDF**.

The sections below describe each step in more detail.

---

### Building a report

The header row contains the most frequently used controls:

| Control | Description |
|---|---|
| Template dropdown | Switches between saved templates |
| **Builder** / **JSON** | Toggles between the form editor and direct editing of the template definition |
| **Save** | Persists the current template |
| Date picker | Sets the report-wide time range |
| **New Template** | Creates an empty template |
| **Text** / **Visualization** / **Image** / **Page Break** | Adds a section of that kind |
| **Import Template** | Loads a template from a `.json` file |
| **Export Template** | Downloads the current template as `.json` |
| **Export PDF** | Renders the preview to a PDF |
| **Delete** | Removes the template |

#### Section types

A report is an ordered list of sections. There are four kinds:

**Visualization**: embeds an existing saved visualization. Search for it by title, or paste its saved-object ID directly if it is known. Options:

- *Height*: in pixels; default 300. This setting has the greatest effect on how the report paginates.
- *Title*: an optional heading rendered above the visualization.
- *Show all rows*: for data tables, removes the UI pagination so the whole table prints instead of only the first page of rows. See the caveat in [Troubleshooting](#troubleshooting).
- *Filters* and *time range*: apply to this section only, overriding the report-wide settings. This is useful for a "last 24h vs last 30d" comparison in one document.

**Text**: free-form prose. `##` at the start of a line creates a heading, which also gives the paginator something to keep with its content.

**Image**: a logo, diagram, or screenshot. The selected file is embedded directly into the template, so the template remains self-contained and portable. Only actual image files are accepted (PNG, JPEG, GIF, WebP, AVIF, BMP). Images cannot be referenced by URL, because doing so would re-fetch the image on every view and expose each reader's IP address to the image's host.

**Page break**: forces the next section onto a new page in the PDF. It appears as a dashed line in the preview and does not appear in the export.

#### Layout

Each section has a width of **full**, **half** or **third**. Adjacent sections narrower than full sit side by side on one row, and the exporter treats that row as a single unit that it will not split across pages.

Styling is available per section (background color, border on any side or all sides, font family, size, bold, italic) and per report (header, footer, and content background; text and accent color; content padding; and the gap between sections).

#### Editing the JSON directly

Switch to **JSON** mode to edit the template definition as text. This is faster than the form for bulk changes, such as reordering twenty sections or pasting a section copied from another template. The **Builder** toggle is disabled while the JSON contains a syntax error, which prevents the editor from being left in a broken state. See [Reference: template JSON](#reference-template-json) for the available fields.

---

### Filters and time range

Filters operate at two levels, and the distinction is important:

**Report-level filters** (`filterFields`) are controls displayed above the report. Define one for each field the reader should be able to pivot on; in the VADR template these are Network Segment, Source IP and Destination IP. Changing one re-renders every section.

**Section-level filters** are fixed in a single section's definition and cannot be changed by the reader. Use these when a section has a specific meaning (for example, "inbound traffic only") regardless of the reader's other filter selections.

Three filter kinds are available at both levels:

| Kind | Fields | Example |
|---|---|---|
| `term` | `value` | `source.ip` is `10.0.0.1` |
| `range` | `min`, `max` | `bytes` between 0 and 1000 |
| `date_range` | `from`, `to` | `@timestamp` from `now-7d` to `now` |

Date-math strings (`now-7d`, `now/d`) are accepted anywhere a bound is accepted.

The date picker at the top sets the report-wide time range. A section with its own time range ignores it.

---

### Preview and page breaks

The preview below the controls displays the live report with page boundaries drawn in. The PDF contains exactly what the preview shows.

Pagination is automatic and avoids splitting content at awkward points. In order of precedence:

1. An explicit **page break** section always breaks the page at that point.
2. Otherwise, a page boundary that would fall in the middle of a section is moved back to the top of that section, provided the section fits on a single page. A section taller than one page must be split, so tall visualizations should be given an explicit page break if the result looks wrong.
3. If a `##` heading sits just above the adjusted boundary, the break moves up to include the heading, so a heading is never orphaned at the bottom of a page.

If a report paginates awkwardly, the solution is almost always to adjust section heights or add a page break rather than work against the layout.

---

### Exporting a PDF

Click **Export PDF**. The report is rendered in the browser and downloaded as a portrait A4 PDF.

Notes:

- Export runs **in the browser**, not on the server. A very long report is limited by the client machine's memory, and the browser tab must remain open and in the foreground during export.
- A typical report is in the single-digit megabytes. A much larger file usually indicates very tall or very numerous visualizations.
- Page-break markers and builder-only controls are automatically hidden from the output.
- Rendering captures the preview, so any content that has not finished loading will be exported incomplete. Allow the preview to finish loading before exporting.

---

### Sharing templates

Templates are stored on the cluster rather than in a file, so moving a template between clusters or sending it to another user requires an explicit export and import.

**To export a template:** select it and click **Export Template**. This produces `<Title>.json`. The export contains the current contents of the editor, including unsaved edits, so click **Save** first to export the stored version.

**To import a template:** click **Import Template** and select the `.json` file. The file is validated on import; if a problem is found, an error message names the offending field, such as `sections[2].src must be an inline image data URL`.

Import always **creates a new template** with a new ID. It never overwrites an existing template, so re-importing a file that has already been imported produces a duplicate rather than an update.

#### Portability limitation

A template refers to visualizations **by ID**. It does not contain them.

For a template to work on another cluster, that cluster must have the same saved visualizations present with the same IDs. In practice, templates built on standard dashboards (such as the dashboards included with Malcolm) transfer without issue, while a template built on custom visualizations requires those visualizations to be exported and imported alongside it through the standard Dashboards saved-objects export.

A section whose visualization is missing displays `Visualization not found: <id>`. The rest of the report still renders, so a partially portable template is usually easy to identify.

---

### Worked example: VADR Network Analysis Report

The template below is a complete, ready-to-use report built on Malcolm's VADR visualizations.

| | |
|---|---|
| Sections | 28 (22 visualizations, 6 text) |
| Report filters | Network Segment (`network.community_id`), Source IP, Destination IP |
| Requires | Malcolm's VADR dashboards |

The template covers segment and host inventory, vendor and OT device breakdowns, traffic by segment, force-directed graphs, DNS queries and answers, problematic and remote-access ports, self-assigned addresses, NTP and IPv6.

To use it, save the JSON below to a file (for example, `vadr-network-analysis.json`), click **Import Template**, select the file, set a time range, and click **Export PDF**.

All 22 visualizations it references come from Malcolm's standard VADR dashboard set, so the template works on any Malcolm instance where those dashboards are imported and is not tied to a particular cluster. Several "Visualization not found" sections indicate that the VADR dashboards are missing on that instance.

```json
{
  "id": "92fb2fe0-64f0-11f1-ac85-252e226a1248",
  "title": "VADR Network Analysis Report",
  "description": "OT/ICS network visibility and anomaly detection report using Malcolm VADR visualizations.",
  "filterFields": [
    {
      "field": "network.community_id",
      "label": "Network Segment",
      "type": "term"
    },
    {
      "field": "source.ip",
      "label": "Source IP",
      "type": "term"
    },
    {
      "field": "destination.ip",
      "label": "Destination IP",
      "type": "term"
    }
  ],
  "comparisonEnabled": false,
  "sections": [
    {
      "type": "text",
      "content": "## Network Inventory\nDiscovered devices, segments, and vendors observed during the reporting window."
    },
    {
      "savedObjectId": "6799a330-2b77-11f0-92dc-5f54cacd4f4e",
      "type": "visualization",
      "title": "Segment IPs",
      "height": 350
    },
    {
      "savedObjectId": "1a8e0d60-2d0c-11f0-af4f-052f357bea07",
      "type": "visualization",
      "title": "OT Devices",
      "height": 350
    },
    {
      "savedObjectId": "c5b7e390-9e06-11ef-8358-f36ccc4ae837",
      "type": "visualization",
      "title": "Vendor Breakdown",
      "height": 300
    },
    {
      "savedObjectId": "278df510-2b78-11f0-92dc-5f54cacd4f4e",
      "type": "visualization",
      "title": "Source IPs",
      "height": 300
    },
    {
      "savedObjectId": "7a488bd0-2b78-11f0-92dc-5f54cacd4f4e",
      "type": "visualization",
      "title": "Destination IPs",
      "height": 300
    },
    {
      "type": "text",
      "content": "## Network Topology\nForce-directed graphs showing communication relationships between segments, IPs, and sessions."
    },
    {
      "savedObjectId": "32c684e0-be65-11ef-9ff5-ff2a2927176e",
      "type": "visualization",
      "title": "Segment Force Directed",
      "height": 500
    },
    {
      "savedObjectId": "638d9e80-be63-11ef-9ff5-ff2a2927176e",
      "type": "visualization",
      "title": "Force Directed IPs",
      "height": 500
    },
    {
      "savedObjectId": "a57e8860-3116-11f0-af4f-052f357bea07",
      "type": "visualization",
      "title": "Arkime Session Force Directed",
      "height": 500
    },
    {
      "type": "text",
      "content": "## Traffic Analysis\nTraffic volume by segment, directionality, active services, and self-assigned addresses."
    },
    {
      "savedObjectId": "02ef18f0-bd97-11ef-b43b-112c1ca27e0b",
      "type": "visualization",
      "title": "Traffic by Network Segment",
      "height": 350
    },
    {
      "savedObjectId": "e3565e70-2ba2-11f0-bb82-8ffd215e5a91",
      "type": "visualization",
      "title": "Remote Network Direction",
      "height": 300
    },
    {
      "savedObjectId": "b53df7d0-2ba9-11f0-bb82-8ffd215e5a91",
      "type": "visualization",
      "title": "Inbound / Outbound Ports",
      "height": 350
    },
    {
      "savedObjectId": "448dbb50-a873-11f0-a177-b7d294a41520",
      "type": "visualization",
      "title": "Connection Services",
      "height": 300
    },
    {
      "savedObjectId": "a4d1f720-2ba4-11f0-bb82-8ffd215e5a91",
      "type": "visualization",
      "title": "Self-Assigned Addresses",
      "height": 300
    },
    {
      "type": "text",
      "content": "## DNS Intelligence\nDNS queries, answers, and force-directed IP resolution graph for anomaly detection."
    },
    {
      "savedObjectId": "4b08d790-2d11-11f0-af4f-052f357bea07",
      "type": "visualization",
      "title": "Interesting DNS Queries",
      "height": 350
    },
    {
      "savedObjectId": "08900bf0-2d10-11f0-af4f-052f357bea07",
      "type": "visualization",
      "title": "DNS Answers",
      "height": 350
    },
    {
      "savedObjectId": "00475dd0-a881-11f0-a177-b7d294a41520",
      "type": "visualization",
      "title": "DNS Force Directed IPs",
      "height": 450
    },
    {
      "type": "text",
      "content": "## Security Anomalies\nProblematic ports, remote access activity, NTP anomalies, and overall network log volume."
    },
    {
      "savedObjectId": "80e29db0-9149-11ef-b768-49f7d512ac9c",
      "type": "visualization",
      "title": "Problematic Ports",
      "height": 350
    },
    {
      "savedObjectId": "eff61910-2ba0-11f0-bb82-8ffd215e5a91",
      "type": "visualization",
      "title": "Remote Access Ports",
      "height": 300
    },
    {
      "savedObjectId": "f805d650-adea-11f0-96f4-a1d36a85a6ea",
      "type": "visualization",
      "title": "NTP Force Directed",
      "height": 400
    },
    {
      "savedObjectId": "4fdd16a0-3334-11ef-94c9-09db3014d49a",
      "type": "visualization",
      "title": "Network Logs",
      "height": 350
    },
    {
      "type": "text",
      "content": "## IPv6 Activity\nIPv6 presence and byte volume - notable in OT environments where it is often unexpected."
    },
    {
      "savedObjectId": "dfce9920-2d14-11f0-af4f-052f357bea07",
      "type": "visualization",
      "title": "IPv6 Connections",
      "height": 300
    },
    {
      "savedObjectId": "2bea77f0-2ba5-11f0-bb82-8ffd215e5a91",
      "type": "visualization",
      "title": "IPv6 Bytes",
      "height": 300
    }
  ]
}
```

---

### Troubleshooting

**"Visualization not found: `<id>`"**: the saved visualization does not exist on this cluster, or the ID is incorrect. Verify it in **Stack Management → Saved Objects**. In the builder, an ID can be pasted directly into the search box to test whether it resolves.

**A section is blank or shows an error box**: the visualization usually requires an index pattern or data that does not exist for the selected time range. Open the visualization by itself in Dashboards to confirm it works there first.

**A data table shows only the first few rows**: enable *Show all rows* for that section. A "Top N" table will still be capped, because the limit comes from the visualization's own aggregation size rather than the display. That limit must be changed on the saved visualization itself.

**Clicking a chart does nothing**: this is intentional. Click-to-filter is disabled inside reports, because a click would apply a filter globally and silently skew every other section of the report.

**The filter picker shows no fields for a visualization**: this is expected for Vega and similar visualizations that embed their own query, since there is no index pattern from which to read a field list. Enter the field name manually.

**Filters already defined on the visualization are not listed**: only simple match-phrase filters are detected. Range filters, and any filters embedded in a Vega spec, are not visible to the builder. They still apply when the visualization renders but are not displayed.

**The plugin appears out of date after an upgrade**: clear the browser's `localStorage` for the Dashboards origin and perform a hard reload.

**The PDF is very large, or the browser tab hangs**: the report is too tall to capture in a single pass. Reduce section heights, or split the report into two templates.

---

### Where templates are stored

Templates are saved on the cluster as OpenSearch Dashboards saved objects, in the `.kibana` index of the OpenSearch cluster to which the Dashboards instance is connected.

This has two practical consequences:

- **Templates are not stored locally.** They exist only as saved objects in OpenSearch, with no copy kept as files on the Malcolm host. If that index is lost or rebuilt, the templates are lost with it.
- **Export Template serves as the backup mechanism.** Export and retain the JSON for any template that would be difficult to rebuild by hand.

Templates are intentionally excluded from the standard Dashboards saved-objects export and import, so they do not appear there. Use the plugin's own **Export Template** and **Import Template** buttons instead.

---

### Reference: template JSON

This section describes the structure displayed in **JSON** mode and written by **Export Template**.

```jsonc
{
  "id": "92fb2fe0-64f0-11f1-ac85-252e226a1248",  // assigned by the cluster; ignored on import
  "title": "VADR Network Analysis Report",        // required
  "description": "Per-segment network analysis",
  "comparisonEnabled": false,
  "filterFields": [
    { "field": "network.community_id", "label": "Network Segment", "type": "term" }
  ],
  "style": {
    "headerBg": "#07192e", "footerBg": "#07192e", "contentBg": "#ffffff",
    "textColor": "#1a1b1f", "accentColor": "#00bcd4",
    "contentPadding": 20, "sectionSpacing": 32
  },
  "sections": [ /* see below */ ]
}
```

Sections, by `type`:

```jsonc
{ "type": "text", "content": "## Executive Summary\nTraffic for the period…",
  "width": "full", "style": { "fontSize": 14 } }

{ "type": "visualization",
  "title": "Source IPs",
  "savedObjectId": "278df510-2b78-11f0-92dc-5f54cacd4f4e",  // required
  "savedObjectTitle": "Source IPs",                          // display hint only
  "height": 400,
  "width": "half",
  "showAllRows": true,
  "filters":   [{ "field": "network.direction", "type": "term", "value": "inbound" }],
  "timeRange": { "from": "now-30d", "to": "now" } }

{ "type": "pagebreak" }

{ "type": "image", "src": "data:image/png;base64,iVBORw0KGgo…", "alt": "Site diagram" }
```

| Field | Values |
|---|---|
| `width` | `full`, `half`, `third` |
| `style.borderSides` | `left`, `right`, `left-right`, `top`, `bottom`, `all` |
| `style` (section) | `bg`, `borderColor`, `borderSides`, `fontFamily`, `fontSize`, `fontWeight: "bold"`, `fontStyle: "italic"` |
| filter `type` | `term` (+`value`), `range` (+`min`/`max`), `date_range` (+`from`/`to`) |

Limits: 512 sections, 256 filter fields, title 1024 characters, description 4096 characters. Unrecognized top-level fields are rejected rather than ignored, so a typo in a hand-edited template produces an error instead of silently having no effect.

---

### For developers

Source code is located in [`dashboards/custom-plugins/`]({{ site.github.repository_url }}/blob/{{ site.github.build_revision }}/dashboards/custom-plugins/) in the Malcolm source tree. The `custom-reports/` directory contains the plugin, and `custom-reports-core/` contains the shared UI and logic, which is written against a platform adapter so the same core can target a second host application. The plugin is built directly into the Malcolm dashboards container image by that image's [Dockerfile]({{ site.github.repository_url }}/blob/{{ site.github.build_revision }}/Dockerfiles/dashboards.Dockerfile).

Templates are saved objects of type `smart_report_template`, written through the plugin's own `/api/custom-reports/templates` routes, which perform server-side validation. PDF export is client-side (`html2canvas` + `jsPDF`); the server-side route is a stub.

---

## <a name="ReportingOpensearch"></a>OpenSearch Dashboards Vanilla Reporting Plugin

Malcolm also includes the Reporting plugin for [OpenSearch Dashboards](https://github.com/opensearch-project/reporting). Reports can be generated on-demand or defined using [visualizations and dashboards](dashboards.md#DashboardsVisualizations), [the discover view](dashboards.md#Discover), or [Notebooks](https://opensearch.org/docs/latest/observing-your-data/notebooks/) pages. See [Reporting](https://opensearch.org/docs/latest/reporting/report-dashboard-index/) in the OpenSearch documentation for usage instructions.

### <a name="KnownIssues"></a>Known Issues

The Malcolm development team is [aware of an issue](https://github.com/idaholab/Malcolm/issues/249) exporting some dashboards as PDF and PNG reports using the Mozilla Firefox web browser. While the root cause and fix are being investigated, users who encounter this bug may try the action in another web browser.
