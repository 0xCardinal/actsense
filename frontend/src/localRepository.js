// Reads a repository folder in the browser and collects the files an audit
// needs: its workflows, the local actions they use, and those actions'
// Dockerfiles and entry points. Nothing else in the folder is read or sent.

const WORKFLOWS = '.github/workflows'
const MAX_FILE_BYTES = 5 * 1024 * 1024
const YAML_FILE = /\.ya?ml$/

// Resolve '.' and '..'; null when the path leaves the repository.
function normalize(path) {
  const out = []
  for (const part of path.replace(/\\/g, '/').split('/')) {
    if (!part || part === '.') continue
    if (part === '..') {
      if (!out.length) return null
      out.pop()
    } else {
      out.push(part)
    }
  }
  return out.join('/')
}

const readFile = (file) => (file && file.size <= MAX_FILE_BYTES ? file.text() : null)

// A folder opened with the File System Access API. The handle stays valid, so
// a recheck reads the files as they are then without asking again.
function handleSource(root) {
  const directory = async (parts) => {
    let dir = root
    for (const part of parts) dir = await dir.getDirectoryHandle(part)
    return dir
  }
  const orNull = async (work) => {
    try {
      return await work()
    } catch (err) {
      if (err.name === 'NotFoundError' || err.name === 'TypeMismatchError') return null
      throw err
    }
  }
  return {
    name: root.name,
    live: true,
    read: (path) => orNull(async () => {
      const parts = path.split('/')
      const name = parts.pop()
      const handle = await (await directory(parts)).getFileHandle(name)
      return readFile(await handle.getFile())
    }),
    list: async (path) => (await orNull(async () => {
      const names = []
      for await (const entry of (await directory(path.split('/'))).values()) {
        if (entry.kind === 'file') names.push(entry.name)
      }
      return names
    })) || [],
  }
}

// A folder chosen through <input webkitdirectory> (Firefox, Safari).
function fileListSource(fileList) {
  const files = new Map()
  let name = 'repository'
  for (const file of fileList) {
    const [root, ...rest] = file.webkitRelativePath.split('/')
    name = root
    files.set(rest.join('/'), file)
  }
  return {
    name,
    live: false,
    read: async (path) => readFile(files.get(path)),
    list: async (path) => [...files.keys()]
      .filter(p => p.startsWith(`${path}/`) && !p.slice(path.length + 1).includes('/'))
      .map(p => p.slice(path.length + 1)),
  }
}

// Ask for a folder. Resolves to null when the user cancels. Call it straight
// from a click: browsers only open the picker on a user gesture.
export async function pickLocalRepository() {
  if (window.showDirectoryPicker) {
    try {
      return handleSource(await window.showDirectoryPicker({ id: 'actsense-repo', mode: 'read' }))
    } catch (err) {
      if (err.name === 'AbortError') return null
      throw err
    }
  }
  return new Promise((resolve) => {
    const input = document.createElement('input')
    input.type = 'file'
    input.webkitdirectory = true
    input.addEventListener('change', () => resolve(input.files.length ? fileListSource(input.files) : null))
    input.addEventListener('cancel', () => resolve(null))
    input.click()
  })
}

// First `key: value` scalar in an action.yml, enough for runs.main and runs.image.
function scalar(yaml, key) {
  const match = yaml.match(new RegExp(`^[ \\t]+["']?${key}["']?[ \\t]*:[ \\t]*(?:"([^"]*)"|'([^']*)'|([^\\s#]+))`, 'm'))
  return match ? match[1] ?? match[2] ?? match[3] : null
}

// Only owner/repo leaves this function: a remote URL can hold credentials.
function githubRemote(config) {
  const section = config?.match(/\[remote "origin"\]([^[]*)/)?.[1]
  const url = section?.match(/^\s*url\s*=\s*(\S+)/m)?.[1]
  const match = url?.match(/(?:^|[/@])(?:www\.|ssh\.)?github\.com(?::\d+)?[:/]([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i)
  return match ? `${match[1]}/${match[2]}` : null
}

// Read the folder into the `local` field of an audit request.
export async function readLocalRepository(source) {
  const files = {}
  const add = async (path) => {
    if (path === null) return null
    if (path in files) return files[path]
    const content = await source.read(path)
    if (content !== null) files[path] = content
    return content
  }

  const workflows = (await source.list(WORKFLOWS)).filter(name => YAML_FILE.test(name))
  if (!workflows.length) {
    throw new Error(`No workflows found in ${source.name}/${WORKFLOWS}. Choose the root folder of a repository.`)
  }
  const references = new Set()
  for (const name of workflows) {
    const content = await add(`${WORKFLOWS}/${name}`)
    for (const match of (content || '').matchAll(/["']?uses["']?\s*:\s*["']?(\.\/[^\s"'#,}]*)/g)) {
      const path = normalize(match[1])
      if (path !== null && !YAML_FILE.test(path)) references.add(path)
    }
  }

  for (const directory of references) {
    const inAction = (path) => normalize(`${directory}/${path}`)
    const action = await add(inAction('action.yml')) ?? await add(inAction('action.yaml'))
    if (!action) continue
    const main = scalar(action, 'main')
    const image = scalar(action, 'image')
    if (main && await add(inAction(main)) === null) await add(inAction('dist/index.js'))
    if (image && !image.startsWith('docker://') && await add(inAction(image)) === null) await add(inAction('Dockerfile'))
  }

  const [config, head] = await Promise.all([
    source.read('.git/config').catch(() => null),
    source.read('.git/refs/remotes/origin/HEAD').catch(() => null),
  ])
  return {
    name: source.name,
    repository: githubRemote(config) || undefined,
    default_branch: head?.match(/^ref: refs\/remotes\/origin\/(\S+)/)?.[1],
    files,
  }
}
