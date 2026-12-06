import type { IntelligenceEngineService } from "../application/intelligence/IntelligenceEngineService.js";
import { KnowledgeClientSessionManager } from "../application/knowledge/KnowledgeClientSessionManager.js";
import type { KnowledgeProjectStoreFactory } from "../application/knowledge/SessionKnowledgeBridge.js";
import type { ReasoningModelPort } from "../ports/ReasoningModelPort.js";
import { SqliteInvestigationProjectStore } from "../sqlite/SqliteInvestigationProjectStore.js";

/**
 * Production composition factory binding `InvestigationProjectStorePort` to
 * the SQLite WAL implementation without exposing `src/sqlite/` to `src/application/`.
 */
export const createSqliteProjectStoreFactory =
  (): KnowledgeProjectStoreFactory => (options) =>
    SqliteInvestigationProjectStore.open(options);

export const createKnowledgeClientSessionManager = (
  adapter: "cli" | "mcp" = "mcp",
  options?: {
    readonly intelligenceEngine?: IntelligenceEngineService;
    readonly reasoningModel?: ReasoningModelPort;
  },
): KnowledgeClientSessionManager =>
  new KnowledgeClientSessionManager(
    createSqliteProjectStoreFactory(),
    adapter,
    options,
  );
