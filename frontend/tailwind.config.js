/** @type {import('tailwindcss').Config} */
// 语义令牌（docs/UI-DESIGN.md §2）：默认暗色，亮色等价（§1.6）。
// 上半部分是存量页面继续引用的 shadcn 语义别名（值指向 index.css 的 HSL 变量）；
// 下半部分按 §2.1/§2.2/§2.6 落令牌：中性色随 data-theme 换值，页面与组件只写令牌类。
export default {
  darkMode: ['class'],
  content: [
    './pages/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    './app/**/*.{ts,tsx}',
    './src/**/*.{ts,tsx}',
  ],
  theme: {
    container: {
      center: true,
      padding: '2rem',
      screens: {
        '2xl': '1400px',
      },
    },
    extend: {
      fontFamily: {
        // §2.3：中文/西文 Noto Sans SC；等宽 JetBrains Mono 用于编号、时间、分数、代码。
        sans: [
          'Noto Sans SC Variable',
          'Inter',
          'PingFang SC',
          'Microsoft YaHei',
          'Noto Sans SC',
          'system-ui',
          'sans-serif',
        ],
        mono: [
          'JetBrains Mono Variable',
          'JetBrains Mono',
          'ui-monospace',
          'SFMono-Regular',
          'Menlo',
          'monospace',
        ],
      },
      colors: {
        // —— shadcn 语义别名（存量页面沿用；HSL 值见 index.css，均为 §2.1 暗色档） ——
        border: 'hsl(var(--border))',
        input: 'hsl(var(--input))',
        ring: 'hsl(var(--ring))',
        background: 'hsl(var(--background))',
        foreground: 'hsl(var(--foreground))',
        primary: {
          DEFAULT: 'hsl(var(--primary))',
          foreground: 'hsl(var(--primary-foreground))',
        },
        secondary: {
          DEFAULT: 'hsl(var(--secondary))',
          foreground: 'hsl(var(--secondary-foreground))',
        },
        destructive: {
          DEFAULT: 'hsl(var(--destructive))',
          foreground: 'hsl(var(--destructive-foreground))',
        },
        muted: {
          DEFAULT: 'hsl(var(--muted))',
          foreground: 'hsl(var(--muted-foreground))',
        },
        accent: {
          DEFAULT: 'hsl(var(--accent))',
          foreground: 'hsl(var(--accent-foreground))',
        },
        popover: {
          DEFAULT: 'hsl(var(--popover))',
          foreground: 'hsl(var(--popover-foreground))',
        },
        card: {
          DEFAULT: 'hsl(var(--card))',
          foreground: 'hsl(var(--card-foreground))',
        },
        // —— §2.1 中性底色 ——
        page: 'var(--page)',
        rail: 'var(--rail)',
        s1: 'var(--s1)',
        s2: 'var(--s2)',
        s3: 'var(--s3)',
        s4: 'var(--s4)',
        s5: 'var(--s5)',
        line: {
          DEFAULT: 'var(--line)',
          strong: 'var(--line-strong)',
          soft: 'var(--line-soft)',
        },
        // —— §2.1 文本阶梯 ——
        ink: {
          1: 'var(--ink-1)',
          2: 'var(--ink-2)',
          3: 'var(--ink-3)',
          4: 'var(--ink-4)',
          5: 'var(--ink-5)',
          6: 'var(--ink-6)',
        },
        // —— §2.2 严重度：主色 + 图表色 + 软胶囊三件套（描边/底/字） ——
        sev: {
          critical: {
            DEFAULT: '#E7000B',
            chart: '#DC2626',
            soft: { border: '#82181A', bg: '#2E0909', text: '#FFA2A2' },
          },
          high: {
            DEFAULT: '#FF2056',
            chart: '#F43F5E',
            soft: { border: '#F43F5E', bg: '#310B16', text: '#FB7185' },
          },
          medium: {
            DEFAULT: '#FFB900',
            chart: '#F59E0B',
            soft: { border: '#963C00', bg: '#2D170B', text: '#FFD230' },
          },
          low: {
            DEFAULT: '#00BCFF',
            chart: '#00BCFF',
            soft: { border: '#00598A', bg: '#0D2636', text: '#74D4FF' },
          },
          unknown: '#A1A1A1',
        },
        // —— §2.2 成熟度 T0–T4 ——
        tier: {
          t4: '#C4B5FD',
          t4border: '#5D0EC0',
          t4bg: '#1C0B39',
          t3: '#00D492',
          t2: '#50A2FF',
          t1: '#FFB900',
          t0: '#A1A1A1',
        },
        // —— §2.2 状态与功能色 ——
        ok: {
          DEFAULT: '#00D492',
          deep: '#009966',
          tag: { DEFAULT: '#5EE9B5', bg: '#0C221C', border: '#006045' },
          archive: { DEFAULT: '#5AE0AE', bg: '#0A201B', border: '#006045' },
        },
        warn: {
          DEFAULT: '#FE9A00',
          icon: '#E17100',
          text: '#FFD230',
        },
        epss: {
          DEFAULT: '#F9CD2F',
          bg: '#28160C',
          border: '#963C00',
        },
        poison: {
          DEFAULT: '#A50036',
          bg: '#360917',
          text: '#FB7185',
        },
        kev: {
          DEFAULT: '#9F0712',
          bg: '#320D0D',
          text: '#FFA2A2',
        },
        info: {
          DEFAULT: '#00BCFF',
          bg: '#0D2636',
          border: '#00598A',
        },
        ai: {
          DEFAULT: '#C4B5FD',
          bg: '#21103E',
          border: '#5D0EC0',
        },
        // 反色主按钮（§2.2 inverse）：底 #E5E5E5、字 #0A0A0A
        inverse: {
          DEFAULT: '#E5E5E5',
          fg: '#0A0A0A',
        },
        // 中性芯片（§5.4 MetricChip CVSS 档）
        cvss: {
          DEFAULT: '#A1A1A1',
          bg: '#27272A',
          border: '#3F3F46',
        },
        // —— §2.5 代码高亮主题 ——
        hl: {
          text: '#EDEDED',
          comment: '#6E6E6E',
          key: '#00BCFF',
          fn: '#00D492',
          string: '#C49B5F',
          num: '#0A97C9',
          yaml: '#EDCA95',
          punct: '#71B3DF',
          lno: '#6C6C6C',
          mark: '#FFD230',
          markbg: '#2F2009',
        },
      },
      borderRadius: {
        // §2.4：卡片 12 / 控件 8 / 芯片 6 / 浮动侧栏 16；胶囊用 rounded-full。
        card: '12px',
        ctl: '8px',
        chip: '6px',
        rail: '16px',
        lg: 'var(--radius)',
        md: 'calc(var(--radius) - 2px)',
        sm: 'calc(var(--radius) - 4px)',
      },
      keyframes: {
        'accordion-down': {
          from: { height: 0 },
          to: { height: 'var(--radix-accordion-content-height)' },
        },
        'accordion-up': {
          from: { height: 'var(--radix-accordion-content-height)' },
          to: { height: 0 },
        },
      },
      animation: {
        'accordion-down': 'accordion-down 0.2s ease-out',
        'accordion-up': 'accordion-up 0.2s ease-out',
      },
    },
  },
  plugins: [],
}
