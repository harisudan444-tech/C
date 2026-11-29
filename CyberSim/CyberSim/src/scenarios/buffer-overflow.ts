import { Scenario } from '@/engine/types';
import { simulateBufferOverflow } from '@/simulators/memorySim';

export const bufferOverflowScenario: Scenario = {
  id: 'buffer-overflow',
  title: 'Stack Buffer Overflow (Memory Visualizer)',
  category: 'system',
  difficulty: 'advanced',
  mode: 'G',
  tags: {
    owasp: 'A03:2021-Injection',
    mitre: 'T1203',
    cwe: 'CWE-121',
  },
  summary:
    'Observe x86_64 call stack frame memory corruption where unbounded buffer input overwrites the stack canary, saved frame pointer (EBP), and return instruction pointer (RIP).',
  lesson: {
    concept: `
### What is a Stack Buffer Overflow?
A stack buffer overflow occurs when a program writes more data to a buffer located on the call stack than the buffer was allocated to hold.

In C/C++, functions like \`strcpy()\`, \`gets()\`, and \`sprintf()\` do not check buffer boundaries. Extra bytes overwrite adjacent memory locations on the stack frame.

---

### Anatomy of an x86_64 Stack Frame
When a function is called, the call stack is organized as follows (growing toward low memory):
1. **Saved Return Address (RIP)**: The memory address of the next instruction to execute after the function returns.
2. **Saved Frame Pointer (EBP/RBP)**: The base pointer of the caller's stack frame.
3. **Stack Canary (Guard Value)**: A random integer placed by the compiler immediately before the saved frame pointer.
4. **Local Variables (e.g. \`char buf[32]\`)**: Space allocated for local function arrays.

---

### Hijacking Control Flow
Because buffer writes copy upwards toward higher memory addresses, providing 48+ bytes into a 32-byte buffer overwrites the Canary, EBP, and finally the **Saved RIP**. When the function executes the \`RET\` instruction, the CPU pops the attacker's value into the Instruction Pointer, hijacking code execution!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Stack Memory Frame',
        body: 'Examine the Stack Frame Visualizer in the right panel. Notice the 32-byte local buffer, canary guard, saved EBP, and saved RIP.',
      },
      {
        id: 's2',
        title: 'Send Overrunning Input Length',
        body: 'Set input length to 56 bytes in the Payload Console. Notice the bytes filling the buffer and spilling into the canary, EBP, and RIP.',
      },
      {
        id: 's3',
        title: 'Observe Instruction Pointer Hijack',
        body: 'Without compiler defenses, RIP is overwritten with 0x00401210 and the attack succeeds.',
      },
      {
        id: 's4',
        title: 'Activate Stack Canaries, Bounds Checking, or ASLR',
        body: 'Toggle Stack Canaries, Bounds Checking, or ASLR in Defense Controls to observe how modern compilers and kernels neutralize memory corruption.',
      },
    ],
    hints: [
      'A 32-byte buffer requires 48+ bytes to reach and overwrite the 8-byte saved return address (RIP).',
      'Stack canaries detect memory corruption right before the RET instruction executes.',
      'Bounds checking (strncpy or safe string classes) stops copying at sizeof(buffer) - 1.',
      'ASLR randomizes memory addresses so hardcoded jump targets result in segmentation faults (SIGSEGV).',
    ],
    glossary: {
      'Stack Frame': 'A section of the runtime call stack holding function parameters, local variables, and return state.',
      'Instruction Pointer (EIP/RIP)': 'The CPU register storing the memory address of the next machine instruction to execute.',
      'Stack Canary': 'A security guard integer placed on the stack before the return pointer to detect buffer overwrites.',
      'ASLR': 'Address Space Layout Randomization, which randomizes stack, heap, and library base addresses in memory.',
    },
    caseStudy: {
      title: 'Morris Internet Worm (1988)',
      summary:
        'Robert Tappan Morris created the first internet worm by exploiting an unchecked gets() call in the UNIX fingerd daemon, allowing arbitrary shellcode execution that infected roughly 10% of all computers connected to the early internet.',
    },
  },
  target: {
    type: 'memory',
    config: {
      architecture: 'x86_64',
      bufferSize: 32,
      savedRipOffset: 48,
    },
  },
  attack: {
    inputs: [
      {
        id: 'inputLength',
        label: 'Input Payload Length (Bytes)',
        type: 'number',
        placeholder: 'e.g. 56',
        defaultValue: 56,
      },
      {
        id: 'payloadText',
        label: 'Buffer Input Data',
        type: 'text',
        placeholder: 'e.g. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        defaultValue: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      },
    ],
    run: (input, defenses) => simulateBufferOverflow(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'stack-canary',
      name: 'Compiler Stack Canaries (-fstack-protector)',
      description: 'Places a randomized sentinel canary value between local buffers and the saved return pointer.',
      effect: 'Aborts process immediately with *** stack smashing detected *** if canary is modified.',
    },
    {
      id: 'bounds-checking',
      name: 'Strict Bounds Checking (strncpy / snprintf)',
      description: 'Replaces unbounded string functions (strcpy) with size-limited alternatives.',
      effect: 'Clamps input copying strictly within allocated buffer boundaries (31 bytes max).',
    },
    {
      id: 'aslr',
      name: 'Address Space Layout Randomization (ASLR)',
      description: 'Randomizes the memory layout of program sections, stack, and dynamic libraries.',
      effect: 'Causes hardcoded return addresses to fault safely with a segmentation violation (SIGSEGV).',
    },
  ],
  codeCompare: {
    language: 'c',
    vulnerable: `// VULNERABLE: Unbounded strcpy allows input to overflow the call stack
void vulnerable_function(char *user_input) {
  char buffer[32];
  // DANGER: strcpy does not check the length of user_input!
  strcpy(buffer, user_input);
}`,
    fixed: `// DEFENDED: strncpy bounds checking + compiler stack canary guard
void safe_function(char *user_input) {
  char buffer[32];
  // SAFE: strncpy enforces maximum copy length of sizeof(buffer) - 1
  strncpy(buffer, user_input, sizeof(buffer) - 1);
  buffer[sizeof(buffer) - 1] = '\\0'; // Guarantee null termination
}`,
  },
  explainer: {
    whyItWorked:
      'The vulnerable function used strcpy without verifying input length. Passing 56 bytes into a 32-byte buffer overwrote the canary, EBP, and saved RIP with 0x00401210, redirecting CPU execution when the RET instruction executed.',
    howDefenseHelps:
      'Stack canaries place a secret canary integer before the return address; if altered, the program terminates before RET executes. Bounds checking (strncpy) prevents data from copying past the 31st byte.',
  },
  quiz: [
    {
      question: 'Which CPU register stores the memory address of the next instruction to execute upon returning from a function in x86_64?',
      options: ['RAX', 'RIP (Instruction Pointer)', 'RSP (Stack Pointer)', 'RSI'],
      answer: 1,
      explanation: 'RIP (Instruction Pointer) holds the memory address of the next instruction; overwriting it on the stack allows attackers to hijack control flow.',
    },
  ],
};
