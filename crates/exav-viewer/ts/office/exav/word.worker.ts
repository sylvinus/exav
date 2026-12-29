import init, * as office from "../../../wasm/exav_viewer_office_docx.js";

import { createDefer } from "./defer.js";
import { servePages, type WorkerScope } from "./serve-pages.js";

servePages(office, () => init(), self as unknown as WorkerScope, createDefer());
