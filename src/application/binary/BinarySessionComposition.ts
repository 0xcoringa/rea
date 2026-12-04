import { InvestigationRecords } from "../investigation/InvestigationRecords.js";
import type { BinarySessionKnowledgeConfig } from "../knowledge/SessionKnowledgeBridge.js";
import type { AnalysisProvider } from "../../ports/AnalysisProvider.js";
import { AnalysisProviderRegistry } from "./AnalysisProviderRegistry.js";
import { BinarySession } from "./BinarySession.js";
import { SessionProviderRouter } from "./SessionProviderRouter.js";
import type { BundleResourceClientFactory } from "./BundleResourceSession.js";
import type { SessionLimitationDelivery } from "./SessionLimitationContext.js";

/**
 * Compose one provider-neutral session from deep-provider selection and
 * disjoint auxiliary operation families.
 */
export const composeBinarySession = (
  registry: AnalysisProviderRegistry,
  auxiliaryProviders: readonly AnalysisProvider[] = [],
  bundleResourceFactory?: BundleResourceClientFactory,
  sessionLimitations?: SessionLimitationDelivery,
): BinarySession =>
  new BinarySession(
    SessionProviderRouter.selectable(registry, auxiliaryProviders),
    new InvestigationRecords(),
    bundleResourceFactory,
    sessionLimitations,
  );

/** Compose a `BinarySession` with an explicit persistent Knowledge Engine store factory. */
export const composeKnowledgeBinarySession = (options: {
  readonly registry: AnalysisProviderRegistry;
  readonly auxiliaryProviders?: readonly AnalysisProvider[];
  readonly bundleResourceFactory?: BundleResourceClientFactory;
  readonly sessionLimitations?: SessionLimitationDelivery;
  readonly knowledgeConfig?: BinarySessionKnowledgeConfig;
}): BinarySession =>
  new BinarySession(
    SessionProviderRouter.selectable(
      options.registry,
      options.auxiliaryProviders ?? [],
    ),
    new InvestigationRecords(),
    options.bundleResourceFactory,
    options.sessionLimitations,
    options.knowledgeConfig,
  );
