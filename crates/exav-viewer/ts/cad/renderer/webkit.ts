/**
 * Whether a browser with this `User-Agent` draws with WebKit: Safari, the Linux
 * builds, and the browsers of iOS, which all draw with it. Chromium's browsers
 * carry "AppleWebKit" in theirs too, but a token of their own (Android
 * browsers as well).
 */
export function isWebKit(userAgent: string): boolean {
  return /AppleWebKit/.test(userAgent) && !/Chrome\/|Chromium\/|Edg\/|OPR\/|Android/.test(userAgent)
}

/**
 * Whether a browser with this `User-Agent` and `navigator.platform` is WebKit's
 * Linux build (GNOME Web, and the WebKit of the tests). It presents a WebGL
 * context made without antialiasing and without a preserved drawing buffer
 * blank; Safari on a Mac does not, and so the buffer is kept in the Linux
 * build only. The platform is looked at too: Playwright's WebKit says
 * "Macintosh" in its user agent on Linux.
 */
export function isWebKitOnLinux(userAgent: string, platform = ''): boolean {
  return isWebKit(userAgent) && (/\bLinux\b/.test(userAgent) || /^Linux/.test(platform))
}
