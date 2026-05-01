import { App, Stack, Workflow, Job, RunnerLabel, checkoutV4, expression } from '@factbird/cdkactions';

const app = new App({ outdir: '.github/workflows', createValidateWorkflow: false });
const stack = new Stack(app, 'ci');

const workflow = new Workflow(stack, 'ci', {
  name: 'CI',
  on: {
    push: { branches: ['main'] },
    pullRequest: { branches: ['main'] },
  },
});

const rustToolchain = (toolchain: string, components: string) => ({
  name: 'Install Rust',
  uses: 'dtolnay/rust-toolchain@master',
  with: { toolchain, components },
});

new Job(workflow, 'check', {
  name: 'Check (${{ matrix.os }}, ${{ matrix.rust }})',
  runsOn: expression<string>('matrix.os') as unknown as RunnerLabel,
  strategy: {
    matrix: {
      os: ['ubuntu-latest', 'macos-latest', 'windows-latest'],
      rust: ['stable', 'nightly'],
    },
  },
  steps: (matrix) => [
    checkoutV4(),
    rustToolchain(matrix.rust as unknown as string, 'clippy,rustfmt'),
    { name: 'Check', run: 'cargo check' },
    { name: 'Test', run: 'cargo test' },
    { name: 'Test (mock)', run: 'cargo test --features mock' },
  ],
});

new Job(workflow, 'fmt', {
  name: 'Format',
  runsOn: RunnerLabel.UBUNTU_LATEST,
  steps: [
    checkoutV4(),
    rustToolchain('stable', 'rustfmt'),
    { name: 'Check formatting', run: 'cargo fmt -- --check' },
  ],
});

new Job(workflow, 'clippy', {
  name: 'Clippy',
  runsOn: RunnerLabel.UBUNTU_LATEST,
  steps: [
    checkoutV4(),
    rustToolchain('stable', 'clippy'),
    { name: 'Clippy', run: 'cargo clippy -- -D warnings' },
  ],
});

new Job(workflow, 'docs', {
  name: 'Documentation',
  runsOn: RunnerLabel.UBUNTU_LATEST,
  steps: [
    checkoutV4(),
    rustToolchain('stable', ''),
    { name: 'Build docs', run: 'cargo doc --no-deps' },
  ],
});

app.synth();
