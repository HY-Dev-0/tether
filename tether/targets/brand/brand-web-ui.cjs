"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");

const DEFAULT_BRAND_NAME = "Tether";
const DEFAULT_BRAND_ASSETS_DIR = path.join(__dirname, "assets");
const DEFAULT_I18N_PATCHES_DIR = path.join(__dirname, "i18n-patches");
const SUPPORTED_I18N_LOCALES = Object.freeze([
  "en",
  "zh-CN",
  "ja",
  "ko",
  "es",
  "fr",
  "pt-BR",
  "ru",
  "ar",
]);
const EXPORT_KEY_TO_LOCALE = Object.freeze({
  en: "en",
  ar: "ar",
  es: "es",
  fr: "fr",
  ja: "ja",
  ko: "ko",
  ptBR: "pt-BR",
  ru: "ru",
  zhCN: "zh-CN",
});
const I18N_PATCH_FILE_RE = /^tether-i18n-patch\.[0-9a-f]+\.js(?:\.(?:br|gz))?$/iu;
const EXISTING_I18N_PATCH_SCRIPT_RE =
  /<script\b[^>]*\bsrc\s*=\s*(?:"(?:[^"]*\/)?tether-i18n-patch[^"]*\.js"|'(?:[^']*\/)?tether-i18n-patch[^']*\.js')[^>]*>\s*<\/script>\s*/giu;
const DEFAULT_BROTLI_QUALITY = 6;
const COMPRESSIBLE_EXTENSIONS = new Set([".js", ".mjs", ".css", ".json", ".svg", ".ico", ".map"]);
const MANIFEST_FILE_SET = new Set(["manifest.json", "manifest.webmanifest"]);
const ICON_128_TARGETS = ["128x128.png", "favicon-128.png", "icon-128.png"];
const ICON_PNG_TARGETS = [
  "icon.png",
  "favicon.png",
  "apple-touch-icon.png",
  "pwa-icon-192.png",
  "pwa-icon-512.png",
  "pwa-icon-maskable-192.png",
  "pwa-icon-maskable-512.png",
];

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function maskOpaqueBlocks(content, pattern) {
  let sentinel = "__TETHER_BRAND_MASK_";
  while (content.includes(sentinel)) {
    sentinel += "_";
  }
  const blocks = [];
  const masked = content.replace(pattern, (match) => {
    const idx = blocks.length;
    blocks.push(match);
    return `${sentinel}${idx}__`;
  });
  const restoreRe = new RegExp(`${sentinel}(\\d+)__`, "gu");
  return {
    masked,
    restore(text) {
      return text.replace(restoreRe, (_match, idx) => blocks[Number(idx)]);
    },
  };
}

function upsertMetaTagInFragment(fragment, metaName, brandName, insertMode) {
  const escaped = escapeHtml(brandName);
  const desiredTag = `<meta name="${metaName}" content="${escaped}" />`;
  const targetLower = metaName.toLowerCase();
  const metaTagRe = /<meta\b[^>]*>/giu;
  let updated = false;

  const nextFragment = fragment.replace(metaTagRe, (tag) => {
    const nameMatch = /\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/iu.exec(tag);
    const foundName = (nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? "").toLowerCase();
    if (foundName !== targetLower) {
      return tag;
    }
    updated = true;
    const contentRe = /\bcontent\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/iu;
    if (contentRe.test(tag)) {
      return tag.replace(contentRe, () => `content="${escaped}"`);
    }
    return tag.replace(/\/?>$/u, (ending) => ` content="${escaped}"${ending}`);
  });

  if (updated) {
    return nextFragment;
  }
  if (insertMode === "append") {
    return `${nextFragment}${desiredTag}\n`;
  }
  return `${desiredTag}\n${nextFragment}`;
}

function updateI18nPatchScript(fragment, scriptSrc, mode) {
  const opaquePattern =
    mode === "document"
      ? /<!--[\s\S]*?-->|<style\b[^>]*>[\s\S]*?<\/style>|<svg\b[^>]*>[\s\S]*?<\/svg>/giu
      : /<!--[\s\S]*?-->|<style\b[^>]*>[\s\S]*?<\/style>/giu;
  const { masked, restore } = maskOpaqueBlocks(fragment, opaquePattern);
  let next = masked.replace(EXISTING_I18N_PATCH_SCRIPT_RE, () => "");
  if (typeof scriptSrc === "string" && scriptSrc.length > 0) {
    const desiredTag = `<script src="${escapeHtml(scriptSrc)}"></script>`;
    const firstScriptRe = /<script\b/iu;
    if (firstScriptRe.test(next)) {
      next = next.replace(firstScriptRe, (match) => `${desiredTag}\n${match}`);
    } else if (mode === "head") {
      next = `${next}${desiredTag}\n`;
    } else {
      next = `${desiredTag}\n${next}`;
    }
  }
  return restore(next);
}

function brandHtmlDocument(html, brandName = DEFAULT_BRAND_NAME, options) {
  const escaped = escapeHtml(brandName);
  const rawScriptSrc = options ? options.i18nPatchScriptSrc : undefined;
  const shouldUpdateScript =
    rawScriptSrc === null || (typeof rawScriptSrc === "string" && rawScriptSrc.length > 0);
  const titleRe = /<title\b[^>]*>[\s\S]*?<\/title>/iu;
  const headRe = /<head\b[^>]*>([\s\S]*?)<\/head>/iu;
  const headMatch = headRe.exec(html);

  if (headMatch) {
    const headFull = headMatch[0];
    const headInner = headMatch[1];
    const openEnd = headFull.indexOf(">") + 1;
    const headOpen = headFull.slice(0, openEnd);
    const headClose = headFull.slice(openEnd + headInner.length);
    const beforeHead = html.slice(0, headMatch.index);
    const afterHead = html.slice(headMatch.index + headFull.length);

    const { masked, restore } = maskOpaqueBlocks(
      headInner,
      /<!--[\s\S]*?-->|<script\b[^>]*>[\s\S]*?<\/script>|<style\b[^>]*>[\s\S]*?<\/style>/giu,
    );
    let nextHead = titleRe.test(masked)
      ? masked.replace(titleRe, () => `<title>${escaped}</title>`)
      : `${masked}<title>${escaped}</title>\n`;
    nextHead = upsertMetaTagInFragment(nextHead, "application-name", brandName, "append");
    nextHead = upsertMetaTagInFragment(nextHead, "apple-mobile-web-app-title", brandName, "append");
    let restoredHead = restore(nextHead);
    if (shouldUpdateScript) {
      restoredHead = updateI18nPatchScript(restoredHead, rawScriptSrc, "head");
    }
    return `${beforeHead}${headOpen}${restoredHead}${headClose}${afterHead}`;
  }

  const { masked, restore } = maskOpaqueBlocks(
    html,
    /<!--[\s\S]*?-->|<script\b[^>]*>[\s\S]*?<\/script>|<style\b[^>]*>[\s\S]*?<\/style>|<svg\b[^>]*>[\s\S]*?<\/svg>/giu,
  );
  let nextHtml = titleRe.test(masked)
    ? masked.replace(titleRe, () => `<title>${escaped}</title>`)
    : `<title>${escaped}</title>\n${masked}`;
  nextHtml = upsertMetaTagInFragment(nextHtml, "application-name", brandName, "prepend");
  nextHtml = upsertMetaTagInFragment(nextHtml, "apple-mobile-web-app-title", brandName, "prepend");
  let restoredHtml = restore(nextHtml);
  if (shouldUpdateScript) {
    restoredHtml = updateI18nPatchScript(restoredHtml, rawScriptSrc, "document");
  }
  return restoredHtml;
}

function loadI18nPatches(i18nPatchesDir = DEFAULT_I18N_PATCHES_DIR) {
  const resolvedDir = path.resolve(i18nPatchesDir);
  const result = {};
  for (const locale of SUPPORTED_I18N_LOCALES) {
    const filePath = path.join(resolvedDir, `${locale}.json`);
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Invalid i18n patch file (expected JSON object): ${filePath}`);
    }
    result[locale] = parsed;
  }
  return result;
}

function serializeJsonForJs(value) {
  return JSON.stringify(value)
    .replaceAll("<", "\\u003c")
    .replaceAll("\u2028", "\\u2028")
    .replaceAll("\u2029", "\\u2029");
}

function buildI18nPatchRuntimeScript(patchesByLocale) {
  const serializedPatches = serializeJsonForJs(patchesByLocale || {});
  const serializedExportMap = serializeJsonForJs(EXPORT_KEY_TO_LOCALE);
  return `"use strict";
(function (g) {
  var PATCHES = ${serializedPatches};
  var EXPORT_KEY_TO_LOCALE = ${serializedExportMap};
  var appliedByTarget = new WeakMap();
  var wrappedInstances = new WeakSet();
  var hasOwn = Object.prototype.hasOwnProperty;

  function isForbiddenSegment(seg) {
    return seg === "__proto__" || seg === "constructor" || seg === "prototype";
  }

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && !Array.isArray(v);
  }

  function isLikelyAppLocaleResource(obj) {
    return (
      isPlainObject(obj) &&
      isPlainObject(obj.schedules) &&
      isPlainObject(obj.settings) &&
      isPlainObject(obj.sidebar)
    );
  }

  function applyI18nPatches(locale, resource) {
    if (!hasOwn.call(PATCHES, locale) || !isPlainObject(resource)) {
      return resource;
    }
    var patch = PATCHES[locale];
    if (!isPlainObject(patch)) {
      return resource;
    }
    var appliedLocales = appliedByTarget.get(resource);
    if (!appliedLocales) {
      appliedLocales = Object.create(null);
      appliedByTarget.set(resource, appliedLocales);
    }
    if (appliedLocales[locale]) {
      return resource;
    }
    appliedLocales[locale] = true;

    var owned = new WeakSet();
    owned.add(resource);
    var keys = Object.keys(patch);
    for (var i = 0; i < keys.length; i += 1) {
      var dotPath = keys[i];
      var value = patch[dotPath];
      if (typeof value !== "string") continue;
      var segments = dotPath.split(".");
      var unsafe = false;
      for (var s = 0; s < segments.length; s += 1) {
        if (!segments[s] || isForbiddenSegment(segments[s])) {
          unsafe = true;
          break;
        }
      }
      if (unsafe) continue;
      var cursor = resource;
      for (var j = 0; j < segments.length - 1; j += 1) {
        var seg = segments[j];
        var next = hasOwn.call(cursor, seg) ? cursor[seg] : undefined;
        if (isPlainObject(next)) {
          if (!owned.has(next)) {
            var clone = Object.assign({}, next);
            owned.add(clone);
            cursor[seg] = clone;
            cursor = clone;
          } else {
            cursor = next;
          }
        } else {
          var created = {};
          owned.add(created);
          cursor[seg] = created;
          cursor = created;
        }
      }
      cursor[segments[segments.length - 1]] = value;
    }
    return resource;
  }

  function wrapI18nInstance(inst) {
    if (!inst || typeof inst.addResourceBundle !== "function" || wrappedInstances.has(inst)) {
      return;
    }
    wrappedInstances.add(inst);
    if (inst.store && isPlainObject(inst.store.data)) {
      var lngs = Object.keys(inst.store.data);
      for (var i = 0; i < lngs.length; i += 1) {
        var lng = lngs[i];
        var nsMap = inst.store.data[lng];
        if (isPlainObject(nsMap) && isLikelyAppLocaleResource(nsMap.translation)) {
          applyI18nPatches(lng, nsMap.translation);
        }
      }
    }
    var origAdd = inst.addResourceBundle;
    inst.addResourceBundle = function (lng, ns, resources) {
      if (ns === "translation" && isLikelyAppLocaleResource(resources)) {
        applyI18nPatches(lng, resources);
      }
      return origAdd.apply(this, arguments);
    };
  }

  function inspectExports(out) {
    if (!out || typeof out !== "object") return;
    try {
      var mapKeys = Object.keys(EXPORT_KEY_TO_LOCALE);
      for (var i = 0; i < mapKeys.length; i += 1) {
        var exportKey = mapKeys[i];
        var desc = Object.getOwnPropertyDescriptor(out, exportKey);
        if (!desc || !hasOwn.call(desc, "value")) continue;
        var val = desc.value;
        if (isLikelyAppLocaleResource(val)) {
          applyI18nPatches(EXPORT_KEY_TO_LOCALE[exportKey], val);
        }
      }
      var i18nDesc = Object.getOwnPropertyDescriptor(out, "i18n");
      if (i18nDesc && hasOwn.call(i18nDesc, "value") && i18nDesc.value) {
        wrapI18nInstance(i18nDesc.value);
      }
    } catch (_e) {}
  }

  function wrapMetroDefine(defineFn) {
    if (typeof defineFn !== "function" || defineFn.__tetherI18nWrapped) {
      return defineFn;
    }
    var wrappedDefine = function (factory) {
      if (typeof factory !== "function") {
        return defineFn.apply(this, arguments);
      }
      var args = Array.prototype.slice.call(arguments);
      args[0] = function () {
        var ret = factory.apply(this, arguments);
        var moduleArg = arguments[4];
        var exportsArg = arguments[5];
        var out = moduleArg && moduleArg.exports ? moduleArg.exports : exportsArg;
        inspectExports(out);
        return ret;
      };
      return defineFn.apply(this, args);
    };
    wrappedDefine.__tetherI18nWrapped = true;
    return wrappedDefine;
  }

  g.__TETHER_I18N_PATCHES__ = PATCHES;
  g.__TETHER_APPLY_I18N_PATCHES__ = applyI18nPatches;

  var currentDefine = wrapMetroDefine(g.__d);
  Object.defineProperty(g, "__d", {
    configurable: true,
    enumerable: true,
    get: function () {
      return currentDefine;
    },
    set: function (next) {
      currentDefine = wrapMetroDefine(next);
    },
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
`;
}

function removeStaleI18nPatchFiles(targetDistDir) {
  for (const entry of fs.readdirSync(targetDistDir, { withFileTypes: true })) {
    if (entry.isFile() && I18N_PATCH_FILE_RE.test(entry.name)) {
      fs.rmSync(path.join(targetDistDir, entry.name), { force: true });
    }
  }
}

function removeCompressedSidecars(filePath) {
  fs.rmSync(`${filePath}.br`, { force: true });
  fs.rmSync(`${filePath}.gz`, { force: true });
}

function collectFilesRecursively(dir, out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursively(fullPath, out);
    } else if (entry.isFile()) {
      out.push(fullPath);
    }
  }
  return out;
}

function rewriteHtmlFilesAndDropStaleCompressed(targetDistDir, brandName, htmlOptions) {
  let htmlFiles = 0;
  for (const filePath of collectFilesRecursively(targetDistDir)) {
    const lower = filePath.toLowerCase();
    if (lower.endsWith(".html.br") || lower.endsWith(".html.gz")) {
      fs.rmSync(filePath, { force: true });
      continue;
    }
    if (lower.endsWith(".html")) {
      const original = fs.readFileSync(filePath, "utf8");
      const updated = brandHtmlDocument(original, brandName, htmlOptions);
      if (updated !== original) {
        fs.writeFileSync(filePath, updated, "utf8");
      }
      htmlFiles += 1;
    }
  }
  return htmlFiles;
}

function rewriteManifests(targetDistDir, brandName) {
  for (const manifestPath of collectFilesRecursively(targetDistDir)) {
    const baseName = path.basename(manifestPath).toLowerCase();
    if (!MANIFEST_FILE_SET.has(baseName)) continue;
    const raw = fs.readFileSync(manifestPath, "utf8");
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
    parsed.name = brandName;
    parsed.short_name = brandName;
    fs.writeFileSync(manifestPath, `${JSON.stringify(parsed, null, 2)}\n`, "utf8");
    removeCompressedSidecars(manifestPath);
  }
}

function copyBrandIcons(targetDistDir, brandAssetsDir) {
  const icoSrc = path.join(brandAssetsDir, "icon.ico");
  if (fs.existsSync(icoSrc)) {
    const destPath = path.join(targetDistDir, "favicon.ico");
    fs.copyFileSync(icoSrc, destPath);
    removeCompressedSidecars(destPath);
  }

  const png128Src = path.join(brandAssetsDir, "128x128.png");
  if (fs.existsSync(png128Src)) {
    for (const targetName of ICON_128_TARGETS) {
      const destPath = path.join(targetDistDir, targetName);
      if (fs.existsSync(destPath)) {
        fs.copyFileSync(png128Src, destPath);
        removeCompressedSidecars(destPath);
      }
    }
  }

  const pngSrc = path.join(brandAssetsDir, "icon.png");
  if (fs.existsSync(pngSrc)) {
    for (const targetName of ICON_PNG_TARGETS) {
      const destPath = path.join(targetDistDir, targetName);
      if (fs.existsSync(destPath)) {
        fs.copyFileSync(pngSrc, destPath);
        removeCompressedSidecars(destPath);
      }
    }
  }
}

function precompressStaticAssets(targetDistDir, brotliQuality) {
  let compressedFiles = 0;
  for (const filePath of collectFilesRecursively(targetDistDir)) {
    const ext = path.extname(filePath).toLowerCase();
    if (!COMPRESSIBLE_EXTENSIONS.has(ext)) continue;
    const data = fs.readFileSync(filePath);
    const brData = zlib.brotliCompressSync(data, {
      params: { [zlib.constants.BROTLI_PARAM_QUALITY]: brotliQuality },
    });
    const gzData = zlib.gzipSync(data);
    fs.writeFileSync(`${filePath}.br`, brData);
    fs.writeFileSync(`${filePath}.gz`, gzData);
    compressedFiles += 1;
  }
  return compressedFiles;
}

function applyInPlaceWebUiBranding(options) {
  const targetDistDir = path.resolve(options.targetDistDir);
  const brandAssetsDir = path.resolve(options.brandAssetsDir || DEFAULT_BRAND_ASSETS_DIR);
  const brandName = options.brandName || DEFAULT_BRAND_NAME;
  const precompress = options.precompress !== false;
  const brotliQuality = options.brotliQuality ?? DEFAULT_BROTLI_QUALITY;

  let i18nPatchFile = null;
  let htmlOptions;
  removeStaleI18nPatchFiles(targetDistDir);
  if (options.i18nPatchesDir !== null) {
    const patches = loadI18nPatches(options.i18nPatchesDir || DEFAULT_I18N_PATCHES_DIR);
    const script = buildI18nPatchRuntimeScript(patches);
    const hash16 = crypto.createHash("sha256").update(script, "utf8").digest("hex").slice(0, 16);
    i18nPatchFile = `tether-i18n-patch.${hash16}.js`;
    fs.writeFileSync(path.join(targetDistDir, i18nPatchFile), script, "utf8");
    htmlOptions = { i18nPatchScriptSrc: `/${i18nPatchFile}` };
  } else {
    htmlOptions = { i18nPatchScriptSrc: null };
  }

  const htmlFiles = rewriteHtmlFilesAndDropStaleCompressed(targetDistDir, brandName, htmlOptions);
  rewriteManifests(targetDistDir, brandName);
  copyBrandIcons(targetDistDir, brandAssetsDir);
  const compressedFiles = precompress ? precompressStaticAssets(targetDistDir, brotliQuality) : 0;

  return { targetDistDir, htmlFiles, compressedFiles, i18nPatchFile };
}

function isSameOrParentDir(parentDir, childDir) {
  const rel = path.relative(parentDir, childDir);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function stageBrandedWebUi(options) {
  const sourceDistDir = path.resolve(options.sourceDistDir);
  const targetDistDir = path.resolve(options.targetDistDir);
  if (!fs.existsSync(sourceDistDir) || !fs.statSync(sourceDistDir).isDirectory()) {
    throw new Error(`Source web UI dist directory does not exist: ${sourceDistDir}`);
  }
  if (
    isSameOrParentDir(targetDistDir, sourceDistDir) ||
    isSameOrParentDir(sourceDistDir, targetDistDir)
  ) {
    throw new Error(
      `Refusing to stage web UI into ${targetDistDir} because it overlaps source ${sourceDistDir}`,
    );
  }
  fs.rmSync(targetDistDir, { recursive: true, force: true });
  fs.cpSync(sourceDistDir, targetDistDir, { recursive: true, force: true });
  return applyInPlaceWebUiBranding({
    targetDistDir,
    brandAssetsDir: options.brandAssetsDir,
    brandName: options.brandName,
    i18nPatchesDir: options.i18nPatchesDir,
    precompress: options.precompress,
    brotliQuality: options.brotliQuality,
  });
}

module.exports = {
  DEFAULT_BRAND_NAME,
  DEFAULT_BRAND_ASSETS_DIR,
  DEFAULT_I18N_PATCHES_DIR,
  SUPPORTED_I18N_LOCALES,
  COMPRESSIBLE_EXTENSIONS,
  loadI18nPatches,
  buildI18nPatchRuntimeScript,
  brandHtmlDocument,
  applyInPlaceWebUiBranding,
  stageBrandedWebUi,
};
