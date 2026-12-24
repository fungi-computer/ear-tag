import { DatabaseSync } from "node:sqlite";

import type { Grant } from "../src/grants.js";
import { fromNodeSqlite } from "../src/keys-node.js";
import {
  createKeyStore,
  type AuthorityFence,
  type IssuerAuthority,
  type KeyStore,
  type KeyPrincipal,
  type KeyOutcome,
} from "../src/keys.js";
import {
  testVocabulary,
  FIXTURE_CLOCK_START,
  type TestCapability,
} from "./test-vocabulary.js";
import {
  createEpochFixture,
  type EpochEvent,
  type EpochFailure,
} from "./key-epoch.fixture.js";

export function createCommit(
  database: DatabaseSync,
): <Value>(body: () => Value) => Promise<Value> {
  let counter = 0;
  return function commit<Value>(body: () => Value): Promise<Value> {
    return Promise.resolve().then(() => {
      const name = `ear_tag_test_${String(counter++)}`;
      database.exec(`SAVEPOINT ${name}`);
      try {
        const value = body();
        database.exec(`RELEASE ${name}`);
        return value;
      } catch (error) {
        database.exec(`ROLLBACK TO ${name}`);
        database.exec(`RELEASE ${name}`);
        throw error;
      }
    });
  };
}

function mutableClock(start: number) {
  let time = start;
  return {
    now: () => time,
    advance: (ms: number) => {
      time += ms;
    },
  };
}

/** A key-store test double, built the same way against every SQL backend. */
export type TestFixture = Readonly<{
  /** SQL-host methods are synchronous locally; real DO RPC transports them asynchronously. */
  store: Omit<
    KeyStore<TestCapability>,
    "current" | "close" | "ownerOf" | "decisionCommitted"
  > &
    Readonly<{
      decisionCommitted: (decisionId: string) => boolean | Promise<boolean>;
      ownerOf: (keyId: string) => string | null | Promise<string | null>;
      current: (
        principal: KeyPrincipal<TestCapability>,
      ) =>
        | KeyOutcome<KeyPrincipal<TestCapability>>
        | Promise<KeyOutcome<KeyPrincipal<TestCapability>>>;
      close: (closedAt: number) => KeyOutcome<void> | Promise<KeyOutcome<void>>;
    }>;
  /** Every authority-change fence recorded so far, in order. */
  fences: () => Promise<readonly AuthorityFence[]>;
  epochEvents: () => Promise<readonly EpochEvent[]>;
  failNext: (at: EpochFailure) => Promise<void>;
  /** Move the fixture's virtual clock forward by this many milliseconds. */
  advanceClock: (ms: number) => Promise<void>;
  /** Release any resources the fixture holds. */
  close: () => Promise<void>;
}>;

/** Per-test authorization policy a fixture's `authorizeIssuer` reads. */
export type FixturePolicy = Readonly<{
  bounded?: ReadonlyMap<string, readonly Grant<TestCapability>[]>;
  deny?: ReadonlySet<string>;
  administrators?: ReadonlySet<string>;
}>;

/** Builds one fresh, isolated key-store test double. */
export type CreateFixture = (policy?: FixturePolicy) => Promise<TestFixture>;

function authorizeIssuerFor(
  policy: FixturePolicy,
): (actorId: string) => Promise<IssuerAuthority<TestCapability> | null> {
  return (actorId) => {
    if (policy.deny?.has(actorId)) return Promise.resolve(null);
    const revokesOthers = policy.administrators?.has(actorId) === true;
    const bounded = policy.bounded?.get(actorId);
    if (bounded !== undefined)
      return Promise.resolve({
        kind: "bounded",
        grants: bounded,
        revokesOthers,
      });
    return Promise.resolve({ kind: "unrestricted", revokesOthers });
  };
}

/**
 * A key store over a real, in-memory `node:sqlite` database through the
 * package's own `fromNodeSqlite` adapter.
 */
export function createNodeSqliteFixture(
  policy: FixturePolicy = {},
): Promise<TestFixture> {
  const database = new DatabaseSync(":memory:");
  const clock = mutableClock(FIXTURE_CLOCK_START);
  const fences: AuthorityFence[] = [];
  const epochs = createEpochFixture(createCommit(database));
  const store = createKeyStore({
    sql: fromNodeSqlite(database),
    commit: epochs.commit,
    epoch: epochs.epoch,
    vocabulary: testVocabulary,
    delegation: { manage: "files.manage" },
    prefix: "test",
    authorizeIssuer: authorizeIssuerFor(policy),
    onAuthorityChange: (fence) => {
      fences.push(fence);
    },
    now: clock.now,
  });
  return Promise.resolve({
    store,
    fences: () => Promise.resolve(fences),
    epochEvents: () => Promise.resolve(epochs.events()),
    failNext: (at) => {
      epochs.failNext(at);
      return Promise.resolve();
    },
    advanceClock: (ms) => {
      clock.advance(ms);
      return Promise.resolve();
    },
    close: () => {
      database.close();
      return Promise.resolve();
    },
  });
}

export {
  testVocabulary,
  FIXTURE_CLOCK_START,
  type TestCapability,
} from "./test-vocabulary.js";
