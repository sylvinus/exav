import { DEFAULT_PACKAGE_LIMITS } from "../core/detect.js";
import { fetchNeeds } from "../core/prefetch.js";
import { writable } from "../core/store.js";
import type { ArchiveController, ArchiveMember, ByteRanges, RenderContext, Renderer, Session, ViewerFile } from "../core/types.js";
import type { ArchiveOptions } from "./index.js";
import { decompressedName, memberPath } from "./names.js";
import { openRanged, rangesWorker, type RangedArchive } from "./ranged.js";
import { volumesAround, type Volumes } from "./volumes.js";

/**
 * What one archive may cost. The library enforces them: an archive is
 * untrusted, and a few kilobytes can decompress to a terabyte. These are far
 * above any real delivery and far below a bomb. The viewer's limits on a
 * ZIP's directory, so that one the detection lets through is listed.
 */
const DEFAULTS = { maxExtractedBytes: DEFAULT_PACKAGE_LIMITS.maxExtractedBytes, maxMembers: DEFAULT_PACKAGE_LIMITS.maxMembers };

type State = ArchiveController extends { get(): infer S } ? S : never;

/**
 * Whether exav's detection takes the file read by `ranges` for a ZIP, from
 * its first bytes. A detection that fails says no: the file is read whole.
 */
async function startsAsZip(ranges: ByteRanges, ctx: RenderContext<ArchiveOptions>): Promise<boolean> {
  if (ranges.size === 0 || ctx.detector.headBytes === 0) return false;
  try {
    const head = await ranges.read(0, Math.min(ctx.detector.headBytes, ranges.size), ctx.signal);
    return (await ctx.detector.sniff(head, ranges.size, ctx.signal)) === "application/zip";
  } catch (error) {
    if (ctx.signal.aborted) throw error;
    console.warn("archive: the first bytes could not be read to tell a ZIP", error);
    return false;
  }
}

/** A ZIP of nothing: its end record alone. */
const EMPTY_ZIP = new Uint8Array(22);
EMPTY_ZIP.set([0x50, 0x4b, 0x05, 0x06]);

/**
 * `@exav/unpack-wasm`, and the worker it reads a Blob in, which it starts for
 * the first archive only and gives no way to start by itself.
 */
async function loadUnpack(): Promise<void> {
  const { Archive } = await import("@exav/unpack-wasm");
  await (await Archive.open(new Blob([EMPTY_ZIP]))).close();
}

/** Not what the members are shown with: their formats are not known yet. */
export const prefetch = () => fetchNeeds({ workers: [rangesWorker], chunks: [loadUnpack] });

export const renderer: Renderer<ArchiveOptions> = {
  async mount(host, ctx) {
    ctx.status({ phase: "loading" });
    // An option given as undefined keeps its default: no limit is lifted by
    // accident.
    const o = ctx.options;
    const limits = {
      maxExtractedBytes: o.maxExtractedBytes ?? DEFAULTS.maxExtractedBytes,
      maxMembers: o.maxMembers ?? DEFAULTS.maxMembers,
    };
    // The members the library named itself: the one of a compressed stream.
    const synthetic = new WeakSet<ArchiveMember>();
    const list = async (archive: RangedArchive): Promise<ArchiveMember[]> => {
      try {
        if (ctx.signal.aborted) throw new DOMException("aborted", "AbortError");
        // Directories are left out: the tree is in the names. A list cut short
        // by a limit ends with an entry that says so, which @exav/unpack-wasm
        // 0.0.4 gives neither index nor size.
        return (await archive.list())
          .map((m, at) => ({ ...m, index: m.index ?? at, uncompressedSize: m.uncompressedSize ?? -1 }))
          .filter((m) => !m.name.endsWith("/"))
          .map((m) => {
            const member = { index: m.index, name: memberPath(m.name), uncompressedSize: m.uncompressedSize, encrypted: m.encrypted };
            if (m.synthetic) synthetic.add(member);
            return member;
          });
      } catch (error) {
        // The archive and its worker are closed whatever went wrong.
        void archive.close();
        throw error;
      }
    };
    // A ZIP read by ranges is read where its central directory and the
    // members opened are. Other formats are walked from their start, and so
    // is a ZIP that could not be read by ranges: read whole, as a Blob, which
    // is read a piece at a time in a worker.
    const given = ctx.file.source;
    const ranges = given && "ranges" in given ? given.ranges : null;
    let chosen: RangedArchive | null = null;
    let members: ArchiveMember[] = [];
    // One part of a split archive is nothing on its own: with the other
    // parts among the files around it, the set is the archive.
    let volumes: Volumes = null;
    if (ctx.file.tree) {
      try {
        volumes = await volumesAround(ctx.file.tree, ctx.signal);
      } catch (error) {
        if (ctx.signal.aborted) throw error;
        console.warn("archive: the volumes of the set could not be read", error);
      }
      if (volumes?.kind === "incomplete") console.warn(`archive: ${ctx.file.name} is a part of a set that is not whole among the files around it`);
    }
    if (volumes?.kind === "joined") {
      const { Archive } = await import("@exav/unpack-wasm");
      chosen = await Archive.open(volumes.data, limits);
      members = await list(chosen);
    } else if (ranges && (await startsAsZip(ranges, ctx))) {
      try {
        chosen = await openRanged(ranges, limits, ctx.signal);
        members = await list(chosen);
      } catch (error) {
        if (ctx.signal.aborted) throw error;
        console.warn("archive: could not be read by ranges, read whole instead", error);
        chosen = null;
      }
    }
    if (!chosen) {
      const { Archive } = await import("@exav/unpack-wasm");
      chosen = await Archive.open(await ctx.source.blob(), limits);
      members = await list(chosen);
      // A compressed stream holds one file, which the library names after the
      // compression ("gzip-content") and marks synthetic: it takes its own
      // name back from the stream's. A tarball (.tar.gz, .tgz...) is shown as
      // the tar inside, as an archive tool shows it, rather than as a list of
      // one; any other stream is decompressed only when its file is opened.
      const only = members.length === 1 ? members[0]! : null;
      if (only && synthetic.has(only)) {
        const name = decompressedName(ctx.file.name, only.name);
        members = [{ ...only, name }];
        if (/\.tar$/i.test(name)) {
          try {
            const entry = await chosen.extract(only.index);
            if (!entry.unsupported && (await ctx.detector.detectBytes(name, entry.bytes, entry.bytes.length, ctx.signal)) === "archive") {
              const inner = await Archive.open(entry.bytes, limits);
              const innerMembers = await list(inner);
              void chosen.close();
              chosen = inner;
              members = innerMembers;
            }
          } catch (error) {
            if (ctx.signal.aborted) {
              void chosen.close();
              throw error;
            }
            // The stream's own list stands: its one file, opened on its own.
            console.warn("archive: the tar inside could not be read", error);
          }
        }
      }
    }
    const archive = chosen;

    const surface = document.createElement("div");
    surface.className = "exav-viewer-archive-member";
    host.append(surface);

    const state = writable<State>({ members, opening: null, opened: null, refused: null });
    let nested: Session | null = null;
    let destroyed = false;

    const back = () => {
      nested?.destroy();
      nested = null;
      state.update((s) => ({ ...s, opened: null }));
    };

    const controller: ArchiveController = {
      ...state,
      async open(index) {
        const member = members.find((m) => m.index === index);
        if (!member || state.get().opening !== null) return;
        back();
        state.update((s) => ({ ...s, opening: index, refused: null }));
        try {
          const entry = await archive.extract(index);
          if (destroyed) return;
          if (entry.unsupported) {
            console.warn(`archive: ${member.name}: ${entry.unsupported}`);
            state.update((s) => ({ ...s, refused: { key: entry.encrypted ? "archive_member_encrypted" : "archive_member_unsupported" } }));
            return;
          }
          // The member's listed name: the library's, or the one a compressed
          // stream's member took back from the stream above.
          const format = await ctx.detector.detectBytes(member.name, entry.bytes, entry.bytes.length, ctx.signal);
          if (destroyed) return;
          if (!format) {
            state.update((s) => ({ ...s, refused: { key: "archive_no_reader" } }));
            return;
          }
          const file: ViewerFile = {
            id: `${ctx.file.id}:${index}`,
            name: member.name,
            path: member.name,
            format,
            source: { bytes: entry.bytes },
            // The other members are the files around it: a drawing finds
            // the ones it refers to among them, extracted when asked for.
            tree: {
              path: member.name,
              paths: members.map((m) => m.name),
              async open(path) {
                const other = members.find((m) => m.name === path);
                if (!other) throw new Error(`no ${path} in the archive`);
                const extracted = await archive.extract(other.index);
                if (extracted.unsupported) throw new Error(`${path}: ${extracted.unsupported}`);
                return { bytes: extracted.bytes };
              },
            },
          };
          const session = ctx.mountNested(surface, file);
          nested = session;
          state.update((s) => ({ ...s, opened: { member, file, session } }));
        } catch (error) {
          console.warn("archive: could not extract", error);
          if (!destroyed) state.update((s) => ({ ...s, refused: { key: "archive_failed_member" } }));
        } finally {
          if (!destroyed) state.update((s) => ({ ...s, opening: null }));
        }
      },
      back,
    };

    ctx.status({ phase: "ready" });
    return {
      controllers: { archive: controller },
      resize: () => nested?.resize(),
      destroy() {
        destroyed = true;
        nested?.destroy();
        nested = null;
        void archive.close();
        surface.remove();
      },
    };
  },
};
