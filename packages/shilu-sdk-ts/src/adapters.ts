/** JSON schemas only. Bind execution to the caller's scoped Memory instance. */
function definitions() {
  const specs: [string, string, string[]][] = [
    ["locate", "Find original witnesses by query.", ["query"]],
    ["open", "Read a witness by ID.", ["witness"]],
    ["resolve", "Check the current decision.", ["subject", "scope", "key"]],
  ];
  return specs.map(([name, description, required]) => {
    const properties = Object.fromEntries(required.map(key =>
      [key, { type: key === "witness" ? "integer" : "string" }]));
    const parameters = { type: "object" as const, properties, required, additionalProperties: false };
    return { name, description, parameters };
  });
}

export function openaiTools() {
  return definitions().map(tool => ({ type: "function" as const, function: tool }));
}

export function anthropicTools() {
  return definitions().map(({ name, description, parameters }) =>
    ({ name, description, input_schema: parameters }));
}

export function vercelTools() {
  return Object.fromEntries(definitions().map(({ name, description, parameters }) =>
    [name, { description, inputSchema: parameters }]));
}
