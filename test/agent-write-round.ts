import type { IdentkitStore } from "../src/storage/types.js";

/**
 * A store whose agent digest writes wait at a barrier during a round, so every call of the round
 * reads the agent before any call writes. A call that ends before its write fails the round.
 */
export function agentWriteRound(inner: IdentkitStore) {
  const agents = inner.agents;
  if (!agents) throw new Error("the store has agents");
  let round: { size: number; arrived: number; gate: PromiseWithResolvers<void> } | null = null;
  const store: IdentkitStore = {
    ...inner,
    agents: {
      ...agents,
      replaceDigest: async (...args) => {
        const open = round;
        if (open) {
          open.arrived += 1;
          if (open.arrived === open.size) {
            round = null;
            open.gate.resolve();
          }
          await open.gate.promise;
        }
        return agents.replaceDigest(...args);
      },
    },
  };
  async function run<T>(size: number, call: () => Promise<T>): Promise<T[]> {
    const gate = Promise.withResolvers<void>();
    gate.promise.catch(() => undefined);
    round = { size, arrived: 0, gate };
    const settled = async (pending: Promise<T>) => {
      try {
        return await pending;
      } finally {
        if (round?.gate === gate) {
          round = null;
          gate.reject(new Error("a call ended before its digest write"));
        }
      }
    };
    return Promise.all(Array.from({ length: size }, () => settled(call())));
  }
  return { store, run };
}
