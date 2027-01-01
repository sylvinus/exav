/**
 * A file read by parts for the PDF worker: what the worker says it is missing
 * is read here, and kept for the worker that replaces one that trapped.
 */
import { createFetcher, requestRange, type Answer, type Whole } from "../../core/http.js";
import type { ByteRanges } from "../../core/types.js";
import { RANKS, type Rank } from "./protocol.js";

/** Ranges closer than this are read as one. */
export const JOIN = 64 * 1024;
/** A file no longer than this is read in one go. */
export const WHOLE_UNDER = 256 * 1024;
/** Reads in flight for pages that are not on screen. */
const BACKGROUND = 2;

export interface Piece {
  offset: number;
  data: Uint8Array;
}

export interface Fetches {
  /** Reads what `id` is missing, as `from, to` pairs. `ready(id)` follows. */
  need(id: number, ranges: Float64Array, rank: Rank): void;
  setRank(id: number, rank: Rank): void;
  /** `id` waits no longer: a read nobody else waits for is aborted. */
  drop(id: number): void;
  /** Forgets who waits, and aborts the reads in flight. */
  reset(): void;
  /** What has been read, to give to a new worker. */
  pieces(): readonly Piece[];
}

export interface FetchHost {
  got(piece: Piece): void;
  /** Everything asked for `id` has been given. */
  ready(id: number): void;
  failed(error: Error): void;
}

interface Flight {
  from: number;
  to: number;
  waiters: Set<number>;
  /** Aborts the read; absent while it waits for its turn. */
  controller?: AbortController;
}

interface Waiter {
  rank: Rank;
  left: Set<Flight>;
}

/** `from, to` pairs in order, those closer than `JOIN` made one. */
export function joined(ranges: Float64Array): [number, number][] {
  const out: [number, number][] = [];
  for (let i = 0; i + 1 < ranges.length; i += 2) {
    const from = ranges[i]!;
    const to = ranges[i + 1]!;
    const last = out[out.length - 1];
    if (last && from - last[1] < JOIN) last[1] = Math.max(last[1], to);
    else out.push([from, to]);
  }
  return out;
}

export function createFetches(source: ByteRanges, host: FetchHost): Fetches {
  const flights = new Set<Flight>();
  const waiters = new Map<number, Waiter>();
  const kept: Piece[] = [];

  const rankOf = (flight: Flight) => Math.min(...[...flight.waiters].map((id) => waiters.get(id)!.rank));

  const settle = (id: number) => {
    const waiter = waiters.get(id);
    if (!waiter || waiter.left.size) return;
    waiters.delete(id);
    host.ready(id);
  };

  const read = async (flight: Flight, controller: AbortController) => {
    const length = flight.to - flight.from;
    try {
      const data = await source.read(flight.from, length, controller.signal);
      if (controller.signal.aborted) return;
      if (data.length !== length) throw new Error(`the file was read short at ${flight.from}`);
      flights.delete(flight);
      const piece = { offset: flight.from, data };
      kept.push(piece);
      host.got(piece);
      for (const id of flight.waiters) {
        waiters.get(id)?.left.delete(flight);
        settle(id);
      }
      pump();
    } catch (error) {
      if (!controller.signal.aborted) host.failed(error instanceof Error ? error : new Error(String(error)));
    }
  };

  /** Starts what may start: what is on screen at once, the rest a few at a time. */
  const pump = () => {
    let background = [...flights].filter((f) => f.controller && rankOf(f) > RANKS.data).length;
    const queued = [...flights].filter((f) => !f.controller).sort((a, b) => rankOf(a) - rankOf(b));
    for (const flight of queued) {
      if (rankOf(flight) > RANKS.data) {
        if (background >= BACKGROUND) continue;
        background++;
      }
      const controller = new AbortController();
      flight.controller = controller;
      void read(flight, controller);
    }
  };

  const covered = (from: number, to: number) => kept.some((p) => p.offset <= from && p.offset + p.data.length >= to);

  return {
    need(id, ranges, rank) {
      const waiter: Waiter = { rank, left: new Set() };
      waiters.set(id, waiter);
      for (const [from, to] of joined(ranges)) {
        // Read since the worker asked.
        if (covered(from, to)) continue;
        let flight = [...flights].find((f) => f.from <= from && f.to >= to);
        if (!flight) flights.add((flight = { from, to, waiters: new Set() }));
        flight.waiters.add(id);
        waiter.left.add(flight);
      }
      pump();
      settle(id);
    },
    setRank(id, rank) {
      const waiter = waiters.get(id);
      if (!waiter) return;
      waiter.rank = rank;
      pump();
    },
    drop(id) {
      const waiter = waiters.get(id);
      if (!waiter) return;
      waiters.delete(id);
      for (const flight of waiter.left) {
        flight.waiters.delete(id);
        if (flight.waiters.size) continue;
        flight.controller?.abort();
        flights.delete(flight);
      }
      pump();
    },
    reset() {
      for (const flight of flights) flight.controller?.abort();
      flights.clear();
      waiters.clear();
    },
    pieces: () => kept,
  };
}

export type UrlBytes =
  | { ranges: ByteRanges }
  /** `ignored`: the server does not send parts. */
  | { data: Uint8Array; ignored?: true };

/** A file at an address: read by ranges where the server answers them. */
export async function urlBytes(url: string, signal: AbortSignal): Promise<UrlBytes> {
  const http = createFetcher({ url }, null, signal);
  const all = async (response: Response) => {
    if (!response.ok) throw new Error(`could not read the file: HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
  };
  const whole = async () => ({ data: await all(await http.get(null, signal)), ignored: true as const });
  let probe: Answer | Whole;
  try {
    probe = await requestRange(http, { from: 0, to: WHOLE_UNDER - 1 }, signal, true);
  } catch (error) {
    if (signal.aborted) throw error;
    // A server, or another origin's rules, that refuses the header.
    return whole();
  }
  if (probe.kind === "whole") return { data: await all(probe.response), ignored: true };
  if (probe.kind === "empty") return { data: new Uint8Array() };
  if (probe.kind === "refused" && probe.status !== 206) throw new Error(`could not read the file: HTTP ${probe.status}`);
  if (probe.kind !== "part" || probe.total === null) return whole();
  const size = probe.total;
  if (size <= probe.bytes.length) return { data: probe.bytes };
  return {
    ranges: {
      size,
      async read(offset, length, readSignal) {
        const to = Math.min(size, offset + length) - 1;
        const answer = await requestRange(http, { from: offset, to, total: size }, readSignal);
        if (answer.kind === "part") return answer.bytes;
        throw new Error(answer.kind === "refused" ? answer.why : `no usable answer for bytes ${offset}-${to}`);
      },
    },
  };
}
