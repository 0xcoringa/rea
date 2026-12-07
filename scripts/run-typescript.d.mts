export function selectTypeScriptCompiler(
  platform: string,
  arch: string,
  optionalDependencies: Readonly<Record<string, string>>,
): "tsrs" | "typescript";

export function resolveTypeScriptCompiler(): {
  readonly name: "tsrs" | "typescript";
  readonly identity: string;
  readonly launcher: string;
};

export function resolveTypeScriptResourcePolicy(input: {
  readonly compilerName: "tsrs" | "typescript";
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly totalMemoryBytes?: number;
  readonly freeMemoryBytes?: number;
  readonly parallelism?: number;
}): {
  readonly defaultArgs: readonly string[];
  readonly envOverrides: Readonly<Record<string, string>>;
  readonly warning: string | undefined;
};
