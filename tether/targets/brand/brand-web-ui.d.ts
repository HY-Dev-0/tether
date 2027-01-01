export interface BrandHtmlDocumentOptions {
  i18nPatchScriptSrc?: string | null;
}

export interface BrandWebUiOptions {
  targetDistDir: string;
  brandAssetsDir?: string;
  brandName?: string;
  i18nPatchesDir?: string | null;
  precompress?: boolean;
  brotliQuality?: number;
}

export interface StageBrandedWebUiOptions extends BrandWebUiOptions {
  sourceDistDir: string;
}

export interface BrandWebUiResult {
  targetDistDir: string;
  htmlFiles: number;
  compressedFiles: number;
  i18nPatchFile: string | null;
}

export const DEFAULT_BRAND_NAME: string;
export const DEFAULT_BRAND_ASSETS_DIR: string;
export const DEFAULT_I18N_PATCHES_DIR: string;
export const SUPPORTED_I18N_LOCALES: readonly string[];
export const COMPRESSIBLE_EXTENSIONS: ReadonlySet<string>;

export function loadI18nPatches(i18nPatchesDir?: string): Record<string, Record<string, string>>;
export function buildI18nPatchRuntimeScript(
  patchesByLocale: Record<string, Record<string, string>>,
): string;
export function brandHtmlDocument(
  html: string,
  brandName?: string,
  options?: BrandHtmlDocumentOptions,
): string;
export function applyInPlaceWebUiBranding(options: BrandWebUiOptions): BrandWebUiResult;
export function stageBrandedWebUi(options: StageBrandedWebUiOptions): BrandWebUiResult;
