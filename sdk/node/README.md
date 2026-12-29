# `@openkedge/kedgeflow`

Node.js Agent Adapter SDK for [KedgeFlow](https://github.com/openkedge/kedgeflow) — an open protocol and reference implementation for governing consequential AI agent actions.

> **Experimental alpha (`0.9.0-alpha.2`).** See the [release notes](https://github.com/openkedge/kedgeflow/blob/main/docs/releases/v0.9.0-alpha.2.md) and [Agent Adapter guide](https://github.com/openkedge/kedgeflow/blob/main/docs/AGENT_ADAPTER.md) for scope and security boundaries.

## Install

```sh
npm install @openkedge/kedgeflow
```

Requires Node.js 20+.

## Usage

Supply your application's pinned `@modelcontextprotocol/client` constructors and configured transport/store:

```js
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { AgentAdapter, FileOperationStore } from '@openkedge/kedgeflow';

const agent = new AgentAdapter({
  Client,
  StreamableHTTPClientTransport,
  config,
  fetch: pinnedFetch,
  tokenProvider,
  proposalKey,
  dpopKey,
  evidenceSource,
  store: new FileOperationStore('/protected/application/kedgeflow-operations'),
});
await agent.connect();
const result = await agent.execute({
  qid: stableOperationId,
  arguments: { node: registeredResourceId, expected_version: observedVersion },
});
const status = await agent.status(stableOperationId);
await agent.close();
```

Subpath imports are also supported (e.g. `@openkedge/kedgeflow/agent-adapter`, `@openkedge/kedgeflow/store`, `@openkedge/kedgeflow/transport`, `@openkedge/kedgeflow/records`).

## License

Apache-2.0
