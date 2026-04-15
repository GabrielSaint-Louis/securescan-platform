/**
 * Complete mock of the vscode module for testing.
 */

export enum DiagnosticSeverity {
  Error = 0,
  Warning = 1,
  Information = 2,
  Hint = 3,
}

export enum StatusBarAlignment {
  Left = 1,
  Right = 2,
}

export enum TreeItemCollapsibleState {
  None = 0,
  Collapsed = 1,
  Expanded = 2,
}

export enum ConfigurationTarget {
  Global = 1,
  Workspace = 2,
  WorkspaceFolder = 3,
}

export enum ViewColumn {
  Active = -1,
  Beside = -2,
  One = 1,
  Two = 2,
}

export enum ProgressLocation {
  Notification = 15,
  SourceControl = 1,
  Window = 10,
}

export class Range {
  constructor(
    public startLine: number,
    public startCharacter: number,
    public endLine: number,
    public endCharacter: number
  ) {}
}

export class Position {
  constructor(
    public line: number,
    public character: number
  ) {}
}

export class Uri {
  static file(path: string): Uri {
    return new Uri("file", "", path, "", "");
  }

  static parse(value: string): Uri {
    return new Uri("file", "", value, "", "");
  }

  static joinPath(base: Uri, ...pathSegments: string[]): Uri {
    const joined = [base.fsPath, ...pathSegments].join("/");
    return Uri.file(joined);
  }

  constructor(
    public scheme: string,
    public authority: string,
    public path: string,
    public query: string,
    public fragment: string
  ) {}

  get fsPath(): string {
    return this.path;
  }

  toString(): string {
    return `${this.scheme}://${this.path}`;
  }
}

export class Diagnostic {
  public source?: string;
  public code?: string | number | { value: string; target: Uri };
  public relatedInformation?: DiagnosticRelatedInformation[];

  constructor(
    public range: Range,
    public message: string,
    public severity: DiagnosticSeverity = DiagnosticSeverity.Error
  ) {}
}

export class DiagnosticRelatedInformation {
  constructor(
    public location: Location,
    public message: string
  ) {}
}

export class Location {
  constructor(
    public uri: Uri,
    public range: Range
  ) {}
}

export class ThemeIcon {
  constructor(
    public id: string,
    public color?: ThemeColor
  ) {}
}

export class ThemeColor {
  constructor(public id: string) {}
}

export class TreeItem {
  public description?: string;
  public tooltip?: string;
  public iconPath?: ThemeIcon | Uri;
  public contextValue?: string;
  public command?: { command: string; title: string; arguments?: unknown[] };

  constructor(
    public label: string,
    public collapsibleState: TreeItemCollapsibleState = TreeItemCollapsibleState.None
  ) {}
}

export class EventEmitter<T> {
  private handlers: Array<(e: T) => void> = [];

  get event(): (listener: (e: T) => void) => { dispose: () => void } {
    return (listener) => {
      this.handlers.push(listener);
      return {
        dispose: () => {
          const idx = this.handlers.indexOf(listener);
          if (idx >= 0) this.handlers.splice(idx, 1);
        },
      };
    };
  }

  fire(data: T): void {
    for (const handler of this.handlers) handler(data);
  }

  dispose(): void {
    this.handlers = [];
  }
}

export class CodeAction {
  public command?: { command: string; title: string; arguments?: unknown[] };
  public diagnostics?: Diagnostic[];
  public isPreferred?: boolean;

  constructor(
    public title: string,
    public kind?: CodeActionKind
  ) {}
}

export class CodeActionKind {
  static readonly QuickFix = new CodeActionKind("quickfix");
  constructor(public value: string) {}
}

// --- Mock StatusBarItem ---
function createMockStatusBarItem(): StatusBarItem {
  return {
    text: "",
    tooltip: "",
    color: undefined,
    command: undefined,
    alignment: StatusBarAlignment.Left,
    priority: 0,
    show: vi.fn(),
    hide: vi.fn(),
    dispose: vi.fn(),
  };
}

export interface StatusBarItem {
  text: string;
  tooltip: string;
  color: ThemeColor | string | undefined;
  command: string | undefined;
  alignment: StatusBarAlignment;
  priority: number;
  show: () => void;
  hide: () => void;
  dispose: () => void;
}

// --- Mock SecretStorage ---
export function createMockSecretStorage(): SecretStorage {
  const store = new Map<string, string>();
  return {
    get: vi.fn((key: string) => Promise.resolve(store.get(key))),
    store: vi.fn((key: string, value: string) => {
      store.set(key, value);
      return Promise.resolve();
    }),
    delete: vi.fn((key: string) => {
      store.delete(key);
      return Promise.resolve();
    }),
    onDidChange: new EventEmitter<{ key: string }>().event,
  };
}

export interface SecretStorage {
  get(key: string): Promise<string | undefined>;
  store(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  onDidChange: (listener: (e: { key: string }) => void) => { dispose: () => void };
}

// --- Mock WebviewPanel ---
export function createMockWebviewPanel(): WebviewPanel {
  const msgEmitter = new EventEmitter<unknown>();
  const disposeEmitter = new EventEmitter<void>();
  return {
    webview: {
      html: "",
      onDidReceiveMessage: msgEmitter.event,
      postMessage: vi.fn(() => Promise.resolve(true)),
      options: {},
      cspSource: "",
      asWebviewUri: (uri: Uri) => uri,
      _msgEmitter: msgEmitter,
    },
    title: "",
    visible: true,
    viewColumn: ViewColumn.One,
    reveal: vi.fn(),
    onDidDispose: disposeEmitter.event,
    dispose: vi.fn(),
    _disposeEmitter: disposeEmitter,
  };
}

export interface WebviewPanel {
  webview: {
    html: string;
    onDidReceiveMessage: (listener: (e: unknown) => void) => { dispose: () => void };
    postMessage: (message: unknown) => Promise<boolean>;
    options: Record<string, unknown>;
    cspSource: string;
    asWebviewUri: (uri: Uri) => Uri;
    _msgEmitter: EventEmitter<unknown>;
  };
  title: string;
  visible: boolean;
  viewColumn: ViewColumn;
  reveal: () => void;
  onDidDispose: (listener: () => void) => { dispose: () => void };
  dispose: () => void;
  _disposeEmitter: EventEmitter<void>;
}

// --- Mock DiagnosticCollection ---
function createMockDiagnosticCollection(): DiagnosticCollection {
  const store = new Map<string, Diagnostic[]>();
  return {
    name: "securescan",
    set: vi.fn((uri: Uri, diags: Diagnostic[]) => {
      store.set(uri.toString(), diags);
    }),
    get: vi.fn((uri: Uri) => store.get(uri.toString())),
    delete: vi.fn((uri: Uri) => store.delete(uri.toString())),
    clear: vi.fn(() => store.clear()),
    forEach: vi.fn((cb: (uri: Uri, diags: Diagnostic[]) => void) => {
      for (const [uriStr, diags] of store) {
        cb(Uri.parse(uriStr), diags);
      }
    }),
    has: vi.fn((uri: Uri) => store.has(uri.toString())),
    dispose: vi.fn(),
    _store: store,
  };
}

export interface DiagnosticCollection {
  name: string;
  set: (uri: Uri, diags: Diagnostic[]) => void;
  get: (uri: Uri) => Diagnostic[] | undefined;
  delete: (uri: Uri) => void;
  clear: () => void;
  forEach: (cb: (uri: Uri, diags: Diagnostic[]) => void) => void;
  has: (uri: Uri) => boolean;
  dispose: () => void;
  _store: Map<string, Diagnostic[]>;
}

// --- Namespace mocks ---
const _configStore: Record<string, unknown> = {
  "securescan.serverUrl": "https://test.securescan.io",
  "securescan.autoScanOnSave": false,
  "securescan.autoScanDebounceMs": 5000,
  "securescan.showBountyStatus": true,
  "securescan.severityFilter": ["critical", "high", "medium", "low", "info"],
};

export function setMockConfig(key: string, value: unknown): void {
  _configStore[key] = value;
}

export const workspace = {
  getConfiguration: vi.fn((section?: string) => ({
    get: vi.fn(<T>(key: string, defaultValue?: T): T => {
      const fullKey = section ? `${section}.${key}` : key;
      return (_configStore[fullKey] as T) ?? (defaultValue as T);
    }),
    update: vi.fn(
      (key: string, value: unknown, _target?: ConfigurationTarget) => {
        const fullKey = section ? `${section}.${key}` : key;
        _configStore[fullKey] = value;
        return Promise.resolve();
      }
    ),
    has: vi.fn((key: string) => {
      const fullKey = section ? `${section}.${key}` : key;
      return fullKey in _configStore;
    }),
  })),
  workspaceFolders: [
    {
      uri: Uri.file("/mock/workspace"),
      name: "workspace",
      index: 0,
    },
  ],
  onDidSaveTextDocument: new EventEmitter<unknown>().event,
};

export const window = {
  showInformationMessage: vi.fn(() => Promise.resolve(undefined)),
  showWarningMessage: vi.fn(() => Promise.resolve(undefined)),
  showErrorMessage: vi.fn(() => Promise.resolve(undefined)),
  showInputBox: vi.fn(() => Promise.resolve(undefined)),
  showQuickPick: vi.fn(() => Promise.resolve(undefined)),
  createStatusBarItem: vi.fn(
    (_alignment?: StatusBarAlignment, _priority?: number) =>
      createMockStatusBarItem()
  ),
  createTreeView: vi.fn(
    (_viewId: string, _options: Record<string, unknown>) => ({
      dispose: vi.fn(),
      reveal: vi.fn(),
      onDidChangeVisibility: new EventEmitter<unknown>().event,
    })
  ),
  createWebviewPanel: vi.fn(
    (
      _viewType: string,
      _title: string,
      _showOptions: ViewColumn,
      _options?: Record<string, unknown>
    ) => createMockWebviewPanel()
  ),
  registerWebviewViewProvider: vi.fn(
    (_viewId: string, _provider: unknown) => ({ dispose: vi.fn() })
  ),
  withProgress: vi.fn(
    async (
      _options: Record<string, unknown>,
      task: (progress: unknown) => Promise<unknown>
    ) => task({ report: vi.fn() })
  ),
};

export const languages = {
  createDiagnosticCollection: vi.fn((_name?: string) =>
    createMockDiagnosticCollection()
  ),
  registerCodeActionsProvider: vi.fn(
    (
      _selector: unknown,
      _provider: unknown,
      _metadata?: unknown
    ) => ({ dispose: vi.fn() })
  ),
};

export const commands = {
  registerCommand: vi.fn(
    (command: string, callback: (...args: unknown[]) => unknown) => {
      _registeredCommands.set(command, callback);
      return { dispose: vi.fn() };
    }
  ),
  executeCommand: vi.fn(
    async (command: string, ...args: unknown[]) => {
      const handler = _registeredCommands.get(command);
      if (handler) return handler(...args);
    }
  ),
};

const _registeredCommands = new Map<
  string,
  (...args: unknown[]) => unknown
>();

export function getRegisteredCommand(
  command: string
): ((...args: unknown[]) => unknown) | undefined {
  return _registeredCommands.get(command);
}

export function clearRegisteredCommands(): void {
  _registeredCommands.clear();
}

// --- Extension context mock ---
export function createMockExtensionContext(): ExtensionContext {
  const subscriptions: Array<{ dispose: () => void }> = [];
  return {
    subscriptions,
    secrets: createMockSecretStorage(),
    extensionUri: Uri.file("/mock/extension"),
    extensionPath: "/mock/extension",
    globalState: {
      get: vi.fn(),
      update: vi.fn(),
      keys: vi.fn(() => []),
    },
    workspaceState: {
      get: vi.fn(),
      update: vi.fn(),
      keys: vi.fn(() => []),
    },
  };
}

export interface ExtensionContext {
  subscriptions: Array<{ dispose: () => void }>;
  secrets: SecretStorage;
  extensionUri: Uri;
  extensionPath: string;
  globalState: { get: unknown; update: unknown; keys: unknown };
  workspaceState: { get: unknown; update: unknown; keys: unknown };
}
