class TelemetryDashboard {
  constructor() {
    this.events = [];
    this.ws = null;
    this.reconnectDelay = 1000;
    this.maxReconnectDelay = 30000;
    this.reconnectInterval = null;
    this.activeFilter = "all";

    this.eventCountEl = document.getElementById("event-count");
    this.connectionDotEl = document.getElementById("connection-dot");
    this.connectionLabelEl = document.getElementById("connection-label");
    this.reconnectLabelEl = document.getElementById("reconnect-label");
    this.resetButtonEl = document.getElementById("reset-button");

    this.topology = new FederationTopology();
    this.timeline = new EventTimeline();
    this.phaseTracker = new PhaseTracker();
    this.chainInspector = new TrustChainInspector();

    this.bindUI();
    this.connect();
  }

  bindUI() {
    document.querySelectorAll(".filter-button").forEach((button) => {
      button.addEventListener("click", () => {
        this.activeFilter = button.dataset.filter;
        document.querySelectorAll(".filter-button").forEach((b) => b.classList.remove("active"));
        button.classList.add("active");
        this.timeline.setFilter(this.activeFilter);
        this.timeline.render(this.events);
      });
    });

    this.resetButtonEl.addEventListener("click", async () => {
      await fetch("/events/reset", { method: "POST" });
      this.clearUI();
    });
  }

  connect() {
    const protocol = window.location.protocol === "https:" ? "wss" : "ws";
    const wsUrl = `${protocol}://${window.location.host}/events/stream`;
    this.ws = new WebSocket(wsUrl);

    this.ws.onopen = () => {
      this.stopReconnectCountdown();
      this.setConnectionStatus(true);
      this.reconnectDelay = 1000;
      this.ws.send(JSON.stringify({ replay: true }));
    };

    this.ws.onmessage = (message) => {
      const msg = JSON.parse(message.data);
      if (msg.type === "event" && msg.event) {
        this.handleEvent(msg.event);
      } else if (msg.type === "replay_complete") {
        this.timeline.scrollToBottom();
      }
    };

    this.ws.onclose = () => {
      this.setConnectionStatus(false);
      const nextDelay = Math.min(this.reconnectDelay * 2, this.maxReconnectDelay);
      this.startReconnectCountdown(Math.floor(nextDelay / 1000), () => this.connect());
      this.reconnectDelay = nextDelay;
    };
  }

  setConnectionStatus(connected) {
    this.connectionDotEl.classList.toggle("connected", connected);
    this.connectionDotEl.classList.toggle("disconnected", !connected);
    this.connectionLabelEl.textContent = connected ? "Connected" : "Disconnected";
    if (connected) {
      this.reconnectLabelEl.textContent = "";
    }
  }

  startReconnectCountdown(seconds, onDone) {
    this.stopReconnectCountdown();
    let remaining = Math.max(1, seconds);
    this.reconnectLabelEl.textContent = `(reconnecting in ${remaining}s)`;
    this.reconnectInterval = window.setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        this.stopReconnectCountdown();
        onDone();
        return;
      }
      this.reconnectLabelEl.textContent = `(reconnecting in ${remaining}s)`;
    }, 1000);
  }

  stopReconnectCountdown() {
    if (this.reconnectInterval !== null) {
      window.clearInterval(this.reconnectInterval);
      this.reconnectInterval = null;
    }
  }

  handleEvent(event) {
    this.events.push(event);
    this.updateEventCount();
    this.timeline.addEvent(event);
    this.topology.updateFromEvent(event);
    this.phaseTracker.updateFromEvent(event);
    this.chainInspector.updateFromEvent(event);
  }

  updateEventCount() {
    const suffix = this.events.length === 1 ? "event" : "events";
    this.eventCountEl.textContent = `${this.events.length} ${suffix}`;
  }

  clearUI() {
    this.events = [];
    this.updateEventCount();
    this.timeline.clear();
    this.topology.reset();
    this.phaseTracker.reset();
    this.chainInspector.reset();
  }
}

class FederationTopology {
  constructor() {
    this.container = document.getElementById("topology");
    this.ensureStaticState();
  }

  ensureStaticState() {
    this.container.querySelectorAll(".tree-node").forEach((node) => {
      node.classList.remove("active", "error", "chain-active");
    });
    this.container.querySelectorAll(".node-badge").forEach((badge) => {
      badge.textContent = "-";
      badge.classList.remove("ok", "fail");
    });
  }

  reset() {
    this.container.querySelectorAll(".leaf-slot").forEach((slot) => {
      slot.innerHTML = "";
    });
    this.ensureStaticState();
  }

  updateFromEvent(event) {
    switch (event.event_type) {
      case "entity_config_served":
        this.activateNode(event.source, "success");
        break;
      case "leaf_provisioned":
        this.addLeafNode(event.data?.parent, event.source);
        this.activateNode(event.source, "success");
        break;
      case "trust_chain_verified":
        this.highlightChainPath(this.extractChainEntities(event.data));
        break;
      case "trust_chain_failed":
      case "error":
        this.flashError(event.source || event.data?.entity_id);
        break;
      default:
        if (event.status === "success") {
          this.activateNode(event.source, "success");
        } else if (event.status === "error") {
          this.flashError(event.source);
        }
    }
  }

  activateNode(entityId, status) {
    const li = this.findEntityNode(entityId);
    if (!li) return;
    const node = li.querySelector(".tree-node");
    node.classList.add("active");
    if (status === "success") {
      this.setBadge(entityId, true);
    }
  }

  addLeafNode(parentEntity, leafEntity) {
    const parent = parentEntity || this.inferParentFromLeaf(leafEntity);
    if (!parent || !leafEntity) return;
    const slot = this.container.querySelector(`.leaf-slot[data-parent-entity="${parent}"]`);
    if (!slot) return;

    if (this.findEntityNode(leafEntity)) return;

    const li = document.createElement("li");
    li.dataset.entityId = leafEntity;
    li.className = "grow-in";
    li.innerHTML = `
      <div class="tree-node node-role-leaf active">
        <span class="node-label">${this.shortenEntity(leafEntity)}</span>
        <span class="node-role">Leaf</span>
        <span class="node-badge ok" data-badge-for="${leafEntity}">✓</span>
      </div>
    `;
    slot.appendChild(li);
  }

  highlightChainPath(entities) {
    if (!Array.isArray(entities) || entities.length === 0) return;
    entities.forEach((entityId, index) => {
      const li = this.findEntityNode(entityId);
      if (!li) return;
      const node = li.querySelector(".tree-node");
      window.setTimeout(() => {
        node.classList.add("chain-active");
        this.setBadge(entityId, true);
        window.setTimeout(() => node.classList.remove("chain-active"), 900);
      }, index * 200);
    });
  }

  flashError(entityId) {
    const li = this.findEntityNode(entityId);
    if (!li) return;
    const node = li.querySelector(".tree-node");
    node.classList.add("error");
    this.setBadge(entityId, false);
    window.setTimeout(() => node.classList.remove("error"), 1200);
  }

  setBadge(entityId, success) {
    const badge = this.container.querySelector(`.node-badge[data-badge-for="${entityId}"]`);
    if (!badge) return;
    badge.textContent = success ? "✓" : "✗";
    badge.classList.toggle("ok", success);
    badge.classList.toggle("fail", !success);
  }

  findEntityNode(entityId) {
    if (!entityId) return null;
    return this.container.querySelector(`li[data-entity-id="${entityId}"]`);
  }

  inferParentFromLeaf(leafEntity) {
    if (!leafEntity || typeof leafEntity !== "string") return null;
    if (leafEntity.includes("registry.alice")) {
      return "https://alice.federation.chadig.com";
    }
    if (leafEntity.includes("builders.bob")) {
      return "https://bob.federation.chadig.com";
    }
    return null;
  }

  extractChainEntities(data) {
    if (!data || typeof data !== "object") return [];
    if (Array.isArray(data.entities)) return data.entities;
    if (Array.isArray(data.chain)) {
      return data.chain.map((item) => {
        if (typeof item === "string") return item;
        return item.entity || item.iss || item.sub || "";
      }).filter(Boolean);
    }
    if (Array.isArray(data.trust_chain_entities)) return data.trust_chain_entities;
    return [];
  }

  shortenEntity(entityId) {
    try {
      return new URL(entityId).hostname.replace(".federation.chadig.com", "");
    } catch {
      return entityId;
    }
  }
}

class EventTimeline {
  constructor() {
    this.container = document.getElementById("timeline");
    this.activeFilter = "all";
    this.autoScroll = true;

    this.container.addEventListener("scroll", () => {
      const bottomOffset = this.container.scrollHeight - this.container.scrollTop - this.container.clientHeight;
      this.autoScroll = bottomOffset < 18;
    });
  }

  setFilter(filter) {
    this.activeFilter = filter;
  }

  clear() {
    this.container.innerHTML = "";
  }

  render(events) {
    this.clear();
    events.forEach((event) => this.addEvent(event));
    this.scrollToBottom();
  }

  addEvent(event) {
    if (!this.matchesFilter(event)) return;
    const row = this.createEventRow(event);
    this.container.appendChild(row);
    if (this.autoScroll) {
      row.scrollIntoView({ behavior: "smooth", block: "end" });
    }
  }

  matchesFilter(event) {
    if (this.activeFilter === "all") return true;
    if (this.activeFilter === "errors") {
      return event.status === "error" || event.phase === "error" || event.event_type === "error";
    }
    return event.phase === this.activeFilter;
  }

  createEventRow(event) {
    const row = document.createElement("div");
    const phaseClass = `phase-${(event.phase || "unknown").replace(/\s+/g, "-")}`;
    row.className = `event-row event-${event.status || "unknown"} ${phaseClass}`;
    row.setAttribute("role", "button");
    row.setAttribute("tabindex", "0");
    row.setAttribute("aria-label", `Event ${event.event_type}`);

    row.innerHTML = `
      <span class="event-time">${this.formatTime(event.timestamp)}</span>
      <span class="event-status ${(event.status || "unknown")}">${this.statusIcon(event.status)}</span>
      <span class="event-type">${this.humanize(event.event_type)}</span>
      <span class="event-source">${this.shortenSource(event.source)}</span>
      ${event.duration_ms ? `<span class="event-duration">(${event.duration_ms}ms)</span>` : "<span></span>"}
    `;

    const toggleDetail = () => {
      const detail = row.querySelector(".event-detail");
      if (detail) {
        detail.remove();
        return;
      }
      const d = document.createElement("pre");
      d.className = "event-detail";
      d.textContent = JSON.stringify(event.data || {}, null, 2);
      row.appendChild(d);
    };

    row.addEventListener("click", toggleDetail);
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleDetail();
      }
    });
    return row;
  }

  formatTime(timestamp) {
    try {
      const d = timestamp ? new Date(timestamp) : new Date();
      return new Intl.DateTimeFormat("en-US", {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        fractionalSecondDigits: 3,
      }).format(d);
    } catch {
      return "--:--:--.---";
    }
  }

  shortenSource(source) {
    if (!source) return "unknown";
    try {
      return new URL(source).hostname.replace(".federation.chadig.com", "");
    } catch {
      return String(source).replace(".federation.chadig.com", "");
    }
  }

  humanize(eventType) {
    return String(eventType || "unknown")
      .replace(/_/g, " ")
      .replace(/\b\w/g, (c) => c.toUpperCase());
  }

  statusIcon(status) {
    return { success: "✓", error: "✗", in_progress: "⟳" }[status] || "●";
  }

  scrollToBottom() {
    this.container.scrollTop = this.container.scrollHeight;
  }
}

class PhaseTracker {
  constructor() {
    this.phaseOrder = ["phase1", "phase2", "phase3"];
    this.currentPhase = null;
    this.counts = {
      phase1_entities: 0,
      phase1_statements: 0,
      phase2_leaves: 0,
      phase2_routes: 0,
      phase3_verified: 0,
      phase3_pushed: 0,
      phase3_denied: 0,
    };
  }

  reset() {
    this.currentPhase = null;
    this.phaseOrder.forEach((phase) => this.setPhaseState(phase, "pending"));
    Object.keys(this.counts).forEach((k) => (this.counts[k] = 0));
    this.renderCounts();
  }

  updateFromEvent(event) {
    if (event.event_type === "demo_phase_started") {
      const next = event.data?.phase || event.phase;
      this.transitionPhase(next);
    }

    if (event.event_type === "entity_config_served") this.counts.phase1_entities += 1;
    if (event.event_type === "subordinate_statement_served" || event.event_type === "subordinate_list_served") {
      this.counts.phase1_statements += 1;
    }
    if (event.event_type === "leaf_provisioned") this.counts.phase2_leaves += 1;
    if (event.event_type === "caddy_route_added") this.counts.phase2_routes += 1;
    if (event.event_type === "trust_chain_verified") this.counts.phase3_verified += 1;
    if (event.event_type === "artifact_push_completed") this.counts.phase3_pushed += 1;
    if (event.event_type === "artifact_push_denied") this.counts.phase3_denied += 1;

    this.renderCounts();
  }

  transitionPhase(nextPhase) {
    if (!this.phaseOrder.includes(nextPhase)) return;
    if (this.currentPhase && this.currentPhase !== nextPhase) {
      this.setPhaseState(this.currentPhase, "complete");
    }
    this.currentPhase = nextPhase;
    this.setPhaseState(nextPhase, "active");
  }

  setPhaseState(phase, state) {
    const card = document.querySelector(`.phase-card[data-phase="${phase}"]`);
    if (!card) return;
    card.classList.remove("pending", "active", "complete");
    card.classList.add(state);
    const text = card.querySelector(".phase-state");
    text.textContent = state.charAt(0).toUpperCase() + state.slice(1);
  }

  renderCounts() {
    Object.entries(this.counts).forEach(([key, value]) => {
      const target = document.querySelector(`[data-count-for="${key}"]`);
      if (target) target.textContent = String(value);
    });
  }
}

class TrustChainInspector {
  constructor() {
    this.container = document.getElementById("chain-inspector");
    this.statusEl = document.getElementById("chain-status");
  }

  reset() {
    this.container.innerHTML = "";
    this.statusEl.textContent = "Waiting for trust chain events...";
  }

  updateFromEvent(event) {
    if (event.event_type === "trust_chain_verified" || event.event_type === "trust_chain_assembled") {
      const chain = this.extractChain(event);
      if (chain.length) {
        this.renderChain(chain, {
          statusText: `${this.humanize(event.event_type)} from ${this.shorten(event.source)}`,
          failedEntity: null,
          errorMessage: "",
        });
      }
    }
    if (event.event_type === "trust_chain_failed") {
      const chain = this.extractChain(event);
      this.renderChain(chain, {
        statusText: "Trust chain verification failed",
        failedEntity: event.data?.failed_entity || event.data?.entity || event.source,
        errorMessage: event.data?.error || event.data?.error_description || "Unknown verification error",
      });
    }
  }

  extractChain(event) {
    const data = event.data || {};
    const entities = [];
    const append = (value) => {
      if (typeof value === "string" && !entities.includes(value)) entities.push(value);
    };

    if (Array.isArray(data.entities)) data.entities.forEach(append);
    if (Array.isArray(data.chain)) {
      data.chain.forEach((item) => {
        if (typeof item === "string") append(item);
        if (item && typeof item === "object") append(item.entity || item.iss || item.sub);
      });
    }
    if (Array.isArray(data.trust_chain_entities)) data.trust_chain_entities.forEach(append);
    append(event.source);
    return entities;
  }

  renderChain(entities, options) {
    this.container.innerHTML = "";
    this.statusEl.textContent = options.statusText;

    if (options.errorMessage) {
      this.statusEl.textContent += ` - ${options.errorMessage}`;
      this.statusEl.classList.remove("muted");
    } else {
      this.statusEl.classList.add("muted");
    }

    entities.forEach((entity, index) => {
      const node = document.createElement("div");
      const role = this.roleFor(entity, index, entities.length);
      const failed = options.failedEntity && entity === options.failedEntity;
      node.className = `chain-node ${failed ? "failed" : "verified"}`;
      node.innerHTML = `
        <span class="chain-host">${this.shorten(entity)}</span>
        <span class="chain-role">${role}</span>
        <span class="chain-state">${failed ? "✗ failed" : "✓ verified"}</span>
      `;
      this.container.appendChild(node);
      window.setTimeout(() => node.classList.add("animated"), index * 200);
    });
  }

  roleFor(entity, index, total) {
    if (entity.includes("trust-anchor-1")) return "anchor";
    if (index === 0) return "leaf";
    if (index === total - 1) return "anchor config";
    return "intermediate";
  }

  shorten(entityId) {
    try {
      return new URL(entityId).hostname.replace(".federation.chadig.com", "");
    } catch {
      return entityId || "unknown";
    }
  }

  humanize(value) {
    return String(value || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
  }
}

class AboutRenderer {
  constructor() {
    this.container = document.getElementById("about-content");
    this.loaded = false;
  }

  async load() {
    if (this.loaded) return;
    try {
      const response = await fetch("/about.md");
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const markdown = await response.text();
      this.render(markdown);
      this.loaded = true;
    } catch (err) {
      this.container.innerHTML = `<p class="muted">Failed to load documentation: ${err.message}</p>`;
    }
  }

  render(markdown) {
    const html = marked.parse(markdown);
    this.container.innerHTML = html;
    this.renderMermaidBlocks();
  }

  renderMermaidBlocks() {
    const codeBlocks = this.container.querySelectorAll("pre > code.language-mermaid");
    codeBlocks.forEach((block, index) => {
      const pre = block.parentElement;
      const wrapper = document.createElement("div");
      wrapper.className = "mermaid-diagram";
      wrapper.id = `mermaid-diagram-${index}`;
      wrapper.textContent = block.textContent;
      pre.replaceWith(wrapper);
    });
    if (typeof mermaid !== "undefined") {
      mermaid.run({ nodes: this.container.querySelectorAll(".mermaid-diagram") });
    }
  }
}


class TabController {
  constructor(aboutRenderer) {
    this.aboutRenderer = aboutRenderer;
    this.buttons = document.querySelectorAll(".tab-button");
    this.panels = document.querySelectorAll(".tab-content");
    this.bind();
  }

  bind() {
    this.buttons.forEach((button) => {
      button.addEventListener("click", () => this.switchTo(button.dataset.tab));
    });
  }

  switchTo(tabId) {
    this.buttons.forEach((b) => {
      const isActive = b.dataset.tab === tabId;
      b.classList.toggle("active", isActive);
      b.setAttribute("aria-selected", String(isActive));
    });
    this.panels.forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabId}`);
    });
    if (tabId === "about") {
      this.aboutRenderer.load();
    }
  }
}


window.addEventListener("DOMContentLoaded", () => {
  if (typeof mermaid !== "undefined") {
    mermaid.initialize({
      startOnLoad: false,
      theme: "dark",
      themeVariables: {
        darkMode: true,
        background: "#161b22",
        primaryColor: "#21262d",
        primaryTextColor: "#e6edf3",
        primaryBorderColor: "#30363d",
        lineColor: "#8b949e",
        secondaryColor: "#21262d",
        tertiaryColor: "#161b22",
      },
    });
  }

  const app = new TelemetryDashboard();
  app.phaseTracker.reset();

  const aboutRenderer = new AboutRenderer();
  new TabController(aboutRenderer);
});
