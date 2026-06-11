(window["smartReports_bundle_jsonpfunction"] = window["smartReports_bundle_jsonpfunction"] || []).push([[2],{

/***/ "../smart-reports-core/components/ExportButton.tsx":
/*!******************************************!*\
  !*** .-core/components/ExportButton.tsx ***!
  \******************************************/
/*! exports provided: ExportButton */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "ExportButton", function() { return ExportButton; });
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react */ "react");
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_0__);
/* harmony import */ var _elastic_eui__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! @elastic/eui */ "@elastic/eui");
/* harmony import */ var _elastic_eui__WEBPACK_IMPORTED_MODULE_1___default = /*#__PURE__*/__webpack_require__.n(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__);


const ExportButton = ({
  templateTitle,
  getContainer
}) => {
  const [exporting, setExporting] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(false);
  const [error, setError] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  const handleExport = async () => {
    const container = getContainer();
    if (!container) return;
    setExporting(true);
    setError(null);
    try {
      const html2canvas = (await __webpack_require__.e(/*! import() */ 4).then(__webpack_require__.t.bind(null, /*! html2canvas */ "../../node_modules/html2canvas/dist/html2canvas.js", 7))).default;
      const {
        jsPDF
      } = await __webpack_require__.e(/*! import() */ 5).then(__webpack_require__.bind(null, /*! jspdf */ "../../node_modules/jspdf/dist/jspdf.es.min.js"));
      const canvas = await html2canvas(container, {
        scale: 2,
        useCORS: true,
        logging: false
      });
      const imgData = canvas.toDataURL('image/png');
      const pdf = new jsPDF({
        orientation: 'portrait',
        unit: 'mm',
        format: 'a4'
      });
      const pageWidth = pdf.internal.pageSize.getWidth();
      const pageHeight = pdf.internal.pageSize.getHeight();
      const imgWidthMm = pageWidth;
      const imgHeightMm = canvas.height * imgWidthMm / canvas.width;
      let heightLeft = imgHeightMm;
      let position = 0;
      pdf.addImage(imgData, 'PNG', 0, position, imgWidthMm, imgHeightMm);
      heightLeft -= pageHeight;
      while (heightLeft > 0) {
        position -= pageHeight;
        pdf.addPage();
        pdf.addImage(imgData, 'PNG', 0, position, imgWidthMm, imgHeightMm);
        heightLeft -= pageHeight;
      }
      pdf.save(`${templateTitle}.pdf`);
    } catch (e) {
      setError(e.message || String(e));
    } finally {
      setExporting(false);
    }
  };
  return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", null, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiButton"], {
    size: "s",
    iconType: "exportAction",
    isLoading: exporting,
    onClick: handleExport,
    disabled: exporting
  }, "Export PDF"), error && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiText"], {
    size: "xs",
    color: "danger",
    style: {
      marginTop: 4
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, error)));
};

/***/ }),

/***/ "../smart-reports-core/components/ReportCanvas.tsx":
/*!******************************************!*\
  !*** .-core/components/ReportCanvas.tsx ***!
  \******************************************/
/*! exports provided: ReportCanvas */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "ReportCanvas", function() { return ReportCanvas; });
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react */ "react");
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_0__);
/* harmony import */ var _SectionRenderer__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! ./SectionRenderer */ "../smart-reports-core/components/SectionRenderer.tsx");
/* harmony import */ var _ExportButton__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(/*! ./ExportButton */ "../smart-reports-core/components/ExportButton.tsx");



const ReportCanvas = ({
  adapter,
  template
}) => {
  const bodyRef = Object(react__WEBPACK_IMPORTED_MODULE_0__["useRef"])(null);
  return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    className: "smart-reports__canvas report-canvas--ready"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    className: "smart-reports__canvas-header"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("h1", null, template.title), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_ExportButton__WEBPACK_IMPORTED_MODULE_2__["ExportButton"], {
    templateTitle: template.title,
    getContainer: () => bodyRef.current
  })), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    className: "smart-reports__canvas-body",
    ref: bodyRef
  }, !template.sections || template.sections.length === 0 ? /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", {
    style: {
      color: '#888'
    }
  }, "This template has no sections.") : template.sections.map((section, i) => /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_SectionRenderer__WEBPACK_IMPORTED_MODULE_1__["SectionRenderer"], {
    key: i,
    adapter: adapter,
    section: section
  }))));
};

/***/ }),

/***/ "../smart-reports-core/components/ReportEditor.tsx":
/*!******************************************!*\
  !*** .-core/components/ReportEditor.tsx ***!
  \******************************************/
/*! exports provided: ReportEditor */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "ReportEditor", function() { return ReportEditor; });
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react */ "react");
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_0__);
/* harmony import */ var _elastic_eui__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! @elastic/eui */ "@elastic/eui");
/* harmony import */ var _elastic_eui__WEBPACK_IMPORTED_MODULE_1___default = /*#__PURE__*/__webpack_require__.n(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__);
/* harmony import */ var _template_schema__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(/*! ../template/schema */ "../smart-reports-core/template/schema.ts");
/* harmony import */ var _SectionRenderer__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(/*! ./SectionRenderer */ "../smart-reports-core/components/SectionRenderer.tsx");
/* harmony import */ var _ExportButton__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(/*! ./ExportButton */ "../smart-reports-core/components/ExportButton.tsx");





const ReportEditor = ({
  adapter
}) => {
  const [templates, setTemplates] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])([]);
  const [selectedId, setSelectedId] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])('');
  const [editedJson, setEditedJson] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])('');
  const [liveTemplate, setLiveTemplate] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  const [parseError, setParseError] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  const [loadError, setLoadError] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  const [saving, setSaving] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(false);
  const [saveError, setSaveError] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  const [uploading, setUploading] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(false);
  const [uploadError, setUploadError] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  const [splitPct, setSplitPct] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(40);
  const [splitHeight, setSplitHeight] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(600);
  const fileInputRef = Object(react__WEBPACK_IMPORTED_MODULE_0__["useRef"])(null);
  const previewRef = Object(react__WEBPACK_IMPORTED_MODULE_0__["useRef"])(null);
  const splitContainerRef = Object(react__WEBPACK_IMPORTED_MODULE_0__["useRef"])(null);
  const isDragging = Object(react__WEBPACK_IMPORTED_MODULE_0__["useRef"])(false);
  const handleDragStart = e => {
    e.preventDefault();
    isDragging.current = true;

    // Overlay captures all mouse events so dragging over the textarea/preview doesn't lose tracking
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;cursor:col-resize;';
    document.body.appendChild(overlay);
    const onMove = ev => {
      if (!splitContainerRef.current) return;
      const rect = splitContainerRef.current.getBoundingClientRect();
      const pct = Math.min(75, Math.max(20, (ev.clientX - rect.left) / rect.width * 100));
      setSplitPct(pct);
    };
    const onUp = () => {
      isDragging.current = false;
      document.body.removeChild(overlay);
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  };
  const handleVerticalDragStart = e => {
    e.preventDefault();
    const startY = e.clientY;
    const startHeight = splitHeight;
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;z-index:9999;cursor:row-resize;';
    document.body.appendChild(overlay);
    const onMove = ev => {
      setSplitHeight(Math.max(200, startHeight + (ev.clientY - startY)));
    };
    const onUp = () => {
      document.body.removeChild(overlay);
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    };
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  };
  Object(react__WEBPACK_IMPORTED_MODULE_0__["useEffect"])(() => {
    adapter.getTemplates().then(ts => {
      setTemplates(ts);
      if (ts.length > 0) setSelectedId(ts[0].id);
    }).catch(e => setLoadError(String(e)));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  Object(react__WEBPACK_IMPORTED_MODULE_0__["useEffect"])(() => {
    const t = templates.find(t => t.id === selectedId) || null;
    if (t) {
      setEditedJson(JSON.stringify(t, null, 2));
      setLiveTemplate(t);
      setParseError(null);
      setSaveError(null);
    } else {
      setEditedJson('');
      setLiveTemplate(null);
    }
  }, [selectedId, templates]);
  const handleJsonChange = e => {
    const json = e.target.value;
    setEditedJson(json);
    setSaveError(null);
    try {
      setLiveTemplate(Object(_template_schema__WEBPACK_IMPORTED_MODULE_2__["validateTemplate"])(JSON.parse(json)));
      setParseError(null);
    } catch (err) {
      setParseError(err.message || String(err));
    }
  };
  const handleSave = async () => {
    if (!liveTemplate || !selectedId || parseError) return;
    setSaving(true);
    setSaveError(null);
    try {
      const {
        id: _id,
        ...attrs
      } = liveTemplate;
      const updated = await adapter.updateTemplate(selectedId, attrs);
      setTemplates(prev => prev.map(t => t.id === selectedId ? updated : t));
    } catch (err) {
      setSaveError(err.message || String(err));
    } finally {
      setSaving(false);
    }
  };
  const handleDelete = async () => {
    if (!selectedId || !window.confirm('Delete this template?')) return;
    try {
      await adapter.deleteTemplate(selectedId);
      const remaining = templates.filter(t => t.id !== selectedId);
      setTemplates(remaining);
      setSelectedId(remaining.length > 0 ? remaining[0].id : '');
    } catch (err) {
      setSaveError(err.message || String(err));
    }
  };
  const handleFileChange = async e => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    setUploadError(null);
    setUploading(true);
    try {
      const text = await file.text();
      const validated = Object(_template_schema__WEBPACK_IMPORTED_MODULE_2__["validateTemplate"])(JSON.parse(text));
      const {
        id: _id,
        ...attrs
      } = validated;
      const saved = await adapter.saveTemplate(attrs);
      setTemplates(prev => [...prev, saved]);
      setSelectedId(saved.id);
    } catch (err) {
      setUploadError(err.message || String(err));
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };
  const selectOptions = templates.length === 0 ? [{
    value: '',
    text: '— no templates —'
  }] : templates.map(t => ({
    value: t.id,
    text: t.title
  }));
  const canSave = !parseError && !!liveTemplate && !!selectedId && !saving;
  return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiPage"], {
    paddingSize: "l",
    style: {
      height: '100%'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiPageBody"], {
    style: {
      display: 'flex',
      flexDirection: 'column',
      height: '100%'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexGroup"], {
    alignItems: "center",
    gutterSize: "m",
    style: {
      flexShrink: 0
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], {
    grow: false
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiTitle"], {
    size: "s"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("h2", {
    style: {
      margin: 0
    }
  }, "Smart Reports"))), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], {
    style: {
      maxWidth: 360
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiSelect"], {
    options: selectOptions,
    value: selectedId,
    onChange: e => setSelectedId(e.target.value),
    disabled: templates.length === 0
  })), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], {
    grow: false
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("input", {
    ref: fileInputRef,
    type: "file",
    accept: ".json,application/json",
    style: {
      display: 'none'
    },
    onChange: handleFileChange
  }), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiButton"], {
    size: "s",
    iconType: "importAction",
    isLoading: uploading,
    onClick: () => fileInputRef.current && fileInputRef.current.click()
  }, "Upload template")), selectedId && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], {
    grow: false
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_ExportButton__WEBPACK_IMPORTED_MODULE_4__["ExportButton"], {
    templateTitle: liveTemplate ? liveTemplate.title : 'report',
    getContainer: () => previewRef.current
  })), selectedId && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], {
    grow: false
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiButton"], {
    size: "s",
    color: "danger",
    iconType: "trash",
    onClick: handleDelete
  }, "Delete"))), (loadError || uploadError) && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(react__WEBPACK_IMPORTED_MODULE_0___default.a.Fragment, null, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiSpacer"], {
    size: "s"
  }), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiCallOut"], {
    title: uploadError ? 'Upload failed' : 'Error loading templates',
    color: "danger",
    iconType: "alert",
    size: "s"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, uploadError || loadError))), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiSpacer"], {
    size: "m"
  }), !selectedId ? /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiText"], {
    color: "subdued"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, "Upload a template JSON to get started.")) : /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    style: {
      display: 'flex',
      flexDirection: 'column'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    ref: splitContainerRef,
    style: {
      display: 'flex',
      height: splitHeight,
      minHeight: 0
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    style: {
      width: `${splitPct}%`,
      minWidth: 0,
      display: 'flex',
      flexDirection: 'column'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiPanel"], {
    paddingSize: "m",
    style: {
      display: 'flex',
      flexDirection: 'column',
      height: '100%',
      overflow: 'auto'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexGroup"], {
    alignItems: "center",
    gutterSize: "s",
    style: {
      flexShrink: 0,
      marginBottom: 8
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], null, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("strong", null, "Template JSON"), parseError && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiBadge"], {
    color: "danger",
    style: {
      marginLeft: 8
    }
  }, "parse error")), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiFlexItem"], {
    grow: false
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiButton"], {
    size: "s",
    fill: true,
    disabled: !canSave,
    isLoading: saving,
    onClick: handleSave
  }, "Save"))), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("textarea", {
    value: editedJson,
    onChange: handleJsonChange,
    style: {
      width: '100%',
      height: Math.max(150, splitHeight - 80),
      minHeight: 150,
      fontFamily: 'monospace',
      fontSize: 13,
      lineHeight: 1.6,
      padding: 8,
      border: parseError ? '1px solid #BD271E' : '1px solid #D3DAE6',
      borderRadius: 4,
      resize: 'vertical',
      background: '#1a1b1f',
      color: '#DDD',
      boxSizing: 'border-box'
    },
    spellCheck: false
  }), parseError && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiText"], {
    size: "xs",
    color: "danger",
    style: {
      marginTop: 4,
      flexShrink: 0
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, parseError)), saveError && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiText"], {
    size: "xs",
    color: "danger",
    style: {
      marginTop: 4,
      flexShrink: 0
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, "Save failed: ", saveError)))), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    onMouseDown: handleDragStart,
    style: {
      width: 6,
      flexShrink: 0,
      cursor: 'col-resize',
      background: isDragging.current ? '#535966' : '#3d3e42',
      margin: '0 4px',
      borderRadius: 3
    }
  }), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    style: {
      flex: 1,
      minWidth: 0,
      overflow: 'auto',
      resize: 'both'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiPanel"], {
    paddingSize: "m",
    style: {
      height: '100%',
      overflowY: 'auto'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    ref: previewRef
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("strong", {
    style: {
      display: 'block',
      marginBottom: 12
    }
  }, "Preview"), liveTemplate ? /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(react__WEBPACK_IMPORTED_MODULE_0___default.a.Fragment, null, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiTitle"], {
    size: "m"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("h1", null, liveTemplate.title)), liveTemplate.description && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiText"], {
    color: "subdued"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, liveTemplate.description)), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiSpacer"], {
    size: "m"
  }), (liveTemplate.sections || []).map((section, i) => /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_SectionRenderer__WEBPACK_IMPORTED_MODULE_3__["SectionRenderer"], {
    key: i,
    adapter: adapter,
    section: section
  }))) : /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiText"], {
    color: "subdued"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("p", null, "Edit the JSON to see a preview.")))))), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    onMouseDown: handleVerticalDragStart,
    style: {
      height: 6,
      cursor: 'row-resize',
      background: '#3d3e42',
      margin: '4px 0',
      borderRadius: 3,
      flexShrink: 0
    }
  }))));
};

/***/ }),

/***/ "../smart-reports-core/components/SectionRenderer.tsx":
/*!*********************************************!*\
  !*** .-core/components/SectionRenderer.tsx ***!
  \*********************************************/
/*! exports provided: SectionRenderer */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "SectionRenderer", function() { return SectionRenderer; });
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react */ "react");
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_0__);
/* harmony import */ var _elastic_eui__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! @elastic/eui */ "@elastic/eui");
/* harmony import */ var _elastic_eui__WEBPACK_IMPORTED_MODULE_1___default = /*#__PURE__*/__webpack_require__.n(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__);


const SectionRenderer = ({
  adapter: _adapter,
  section
}) => {
  if (section.type === 'text') {
    return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
      className: "smart-reports__section smart-reports__section--text"
    }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_elastic_eui__WEBPACK_IMPORTED_MODULE_1__["EuiMarkdownFormat"], null, section.content));
  }
  const embedUrl = `/app/visualize#/edit/${section.savedObjectId}` + `?embed=true&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-7d,to:now))` + `&_a=(filters:!())`;
  return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    className: "smart-reports__section smart-reports__section--viz",
    style: {
      marginBottom: '1.5rem'
    }
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("strong", {
    style: {
      display: 'block',
      marginBottom: 6
    }
  }, section.title), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("iframe", {
    src: embedUrl,
    style: {
      width: '100%',
      height: section.height,
      border: 'none',
      borderRadius: 4
    },
    title: section.title
  }));
};

/***/ }),

/***/ "../smart-reports-core/components/TemplateSelector.tsx":
/*!**********************************************!*\
  !*** .-core/components/TemplateSelector.tsx ***!
  \**********************************************/
/*! exports provided: TemplateSelector */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "TemplateSelector", function() { return TemplateSelector; });
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react */ "react");
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_0__);

const TemplateSelector = ({
  adapter,
  onSelect
}) => {
  const [templates, setTemplates] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])([]);
  const [loading, setLoading] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(true);
  const [error, setError] = Object(react__WEBPACK_IMPORTED_MODULE_0__["useState"])(null);
  Object(react__WEBPACK_IMPORTED_MODULE_0__["useEffect"])(() => {
    adapter.getTemplates().then(setTemplates).catch(e => setError(String(e))).finally(() => setLoading(false));
  }, [adapter]);
  if (loading) return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", null, "Loading templates\u2026");
  if (error) return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", null, "Error: ", error);
  if (templates.length === 0) return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", null, "No templates found. Upload a template JSON to get started.");
  return /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("div", {
    className: "smart-reports__template-selector"
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("h2", null, "Select a Report Template"), /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("ul", null, templates.map(t => /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("li", {
    key: t.id
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("button", {
    onClick: () => onSelect(t)
  }, /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("strong", null, t.title), t.description && /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement("span", null, " \u2014 ", t.description))))));
};

/***/ }),

/***/ "../smart-reports-core/index.ts":
/*!***********************!*\
  !*** .-core/index.ts ***!
  \***********************/
/*! exports provided: validateTemplate, ReportCanvas, SectionRenderer, ExportButton, TemplateSelector, ReportEditor */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony import */ var _template_schema__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! ./template/schema */ "../smart-reports-core/template/schema.ts");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "validateTemplate", function() { return _template_schema__WEBPACK_IMPORTED_MODULE_0__["validateTemplate"]; });

/* harmony import */ var _components_ReportCanvas__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! ./components/ReportCanvas */ "../smart-reports-core/components/ReportCanvas.tsx");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "ReportCanvas", function() { return _components_ReportCanvas__WEBPACK_IMPORTED_MODULE_1__["ReportCanvas"]; });

/* harmony import */ var _components_SectionRenderer__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(/*! ./components/SectionRenderer */ "../smart-reports-core/components/SectionRenderer.tsx");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "SectionRenderer", function() { return _components_SectionRenderer__WEBPACK_IMPORTED_MODULE_2__["SectionRenderer"]; });

/* harmony import */ var _components_ExportButton__WEBPACK_IMPORTED_MODULE_3__ = __webpack_require__(/*! ./components/ExportButton */ "../smart-reports-core/components/ExportButton.tsx");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "ExportButton", function() { return _components_ExportButton__WEBPACK_IMPORTED_MODULE_3__["ExportButton"]; });

/* harmony import */ var _components_TemplateSelector__WEBPACK_IMPORTED_MODULE_4__ = __webpack_require__(/*! ./components/TemplateSelector */ "../smart-reports-core/components/TemplateSelector.tsx");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "TemplateSelector", function() { return _components_TemplateSelector__WEBPACK_IMPORTED_MODULE_4__["TemplateSelector"]; });

/* harmony import */ var _components_ReportEditor__WEBPACK_IMPORTED_MODULE_5__ = __webpack_require__(/*! ./components/ReportEditor */ "../smart-reports-core/components/ReportEditor.tsx");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "ReportEditor", function() { return _components_ReportEditor__WEBPACK_IMPORTED_MODULE_5__["ReportEditor"]; });








/***/ }),

/***/ "../smart-reports-core/template/schema.ts":
/*!*********************************!*\
  !*** .-core/template/schema.ts ***!
  \*********************************/
/*! exports provided: validateTemplate */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "validateTemplate", function() { return validateTemplate; });
function validateTemplate(raw) {
  if (typeof raw !== 'object' || raw === null) {
    throw new Error('Template must be a JSON object');
  }
  const t = raw;
  if (typeof t.title !== 'string' || !t.title) {
    throw new Error('Template must have a non-empty "title" string');
  }
  if (!Array.isArray(t.sections)) {
    throw new Error('Template must have a "sections" array');
  }
  const sections = t.sections.map((s, i) => {
    if (typeof s !== 'object' || s === null) throw new Error(`sections[${i}] must be an object`);
    const sec = s;
    if (sec.type === 'text') {
      if (typeof sec.content !== 'string') throw new Error(`sections[${i}].content must be a string`);
      return {
        type: 'text',
        content: sec.content
      };
    }
    if (sec.type === 'visualization') {
      var _sec$title;
      if (typeof sec.savedObjectId !== 'string') throw new Error(`sections[${i}].savedObjectId must be a string`);
      return {
        type: 'visualization',
        title: String((_sec$title = sec.title) !== null && _sec$title !== void 0 ? _sec$title : ''),
        savedObjectId: sec.savedObjectId,
        height: typeof sec.height === 'number' ? sec.height : 300
      };
    }
    throw new Error(`sections[${i}].type must be "text" or "visualization"`);
  });
  const filterFields = Array.isArray(t.filterFields) ? t.filterFields : [];
  return {
    id: typeof t.id === 'string' ? t.id : '',
    title: t.title,
    description: typeof t.description === 'string' ? t.description : undefined,
    filterFields,
    comparisonEnabled: Boolean(t.comparisonEnabled),
    sections
  };
}

/***/ }),

/***/ "./public/application.tsx":
/*!********************************!*\
  !*** ./public/application.tsx ***!
  \********************************/
/*! exports provided: renderApp */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony export (binding) */ __webpack_require__.d(__webpack_exports__, "renderApp", function() { return renderApp; });
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! react */ "react");
/* harmony import */ var react__WEBPACK_IMPORTED_MODULE_0___default = /*#__PURE__*/__webpack_require__.n(react__WEBPACK_IMPORTED_MODULE_0__);
/* harmony import */ var react_dom__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! react-dom */ "react-dom");
/* harmony import */ var react_dom__WEBPACK_IMPORTED_MODULE_1___default = /*#__PURE__*/__webpack_require__.n(react_dom__WEBPACK_IMPORTED_MODULE_1__);
/* harmony import */ var _reports_core__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(/*! ../reports-core */ "./reports-core.ts");



function renderApp(params, adapter) {
  react_dom__WEBPACK_IMPORTED_MODULE_1___default.a.render( /*#__PURE__*/react__WEBPACK_IMPORTED_MODULE_0___default.a.createElement(_reports_core__WEBPACK_IMPORTED_MODULE_2__["ReportEditor"], {
    adapter: adapter
  }), params.element);
  return () => react_dom__WEBPACK_IMPORTED_MODULE_1___default.a.unmountComponentAtNode(params.element);
}

/***/ }),

/***/ "./reports-core.ts":
/*!*************************!*\
  !*** ./reports-core.ts ***!
  \*************************/
/*! exports provided: validateTemplate, ReportCanvas, SectionRenderer, ExportButton, TemplateSelector, ReportEditor */
/***/ (function(module, __webpack_exports__, __webpack_require__) {

"use strict";
__webpack_require__.r(__webpack_exports__);
/* harmony import */ var _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! ../smart-reports-core/index */ "../smart-reports-core/index.ts");
/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "validateTemplate", function() { return _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__["validateTemplate"]; });

/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "ReportCanvas", function() { return _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__["ReportCanvas"]; });

/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "SectionRenderer", function() { return _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__["SectionRenderer"]; });

/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "ExportButton", function() { return _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__["ExportButton"]; });

/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "TemplateSelector", function() { return _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__["TemplateSelector"]; });

/* harmony reexport (safe) */ __webpack_require__.d(__webpack_exports__, "ReportEditor", function() { return _smart_reports_core_index__WEBPACK_IMPORTED_MODULE_0__["ReportEditor"]; });



/***/ })

}]);
//# sourceMappingURL=smartReports.chunk.2.js.map