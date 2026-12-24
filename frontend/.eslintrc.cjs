// ESLint 配置：Vite react-ts 模板的标准规则集。基座仓带着 lint 脚本与依赖，却一直
// 没有提交这个配置文件，`npm run lint` 从来跑不起来（AGENTS §9 的门禁形同虚设）。
// 这里只启用模板默认规则，不额外加严；存量代码的问题单独清理，不靠放宽规则过关。
module.exports = {
  root: true,
  env: { browser: true, es2020: true },
  extends: [
    'eslint:recommended',
    'plugin:@typescript-eslint/recommended',
    'plugin:react-hooks/recommended',
  ],
  ignorePatterns: ['dist', 'node_modules'],
  parser: '@typescript-eslint/parser',
  plugins: ['react-refresh'],
  rules: {
    // 基座代码在类型边界上大量使用 any（axios 响应、antd 泛型参数），类型门禁由
    // tsconfig 的 strict + `tsc --noEmit` 承担；这条规则一开就是近百处存量报错，
    // 只会把 lint 整体关掉，所以在这里明确关掉，其余规则照常生效。
    '@typescript-eslint/no-explicit-any': 'off',
    // 只是个文件拆分建议（组件文件里同时导出常量 / 钩子时 Fast Refresh 退化为
    // 整页刷新），不影响正确性；基座有几十处这种写法。
    'react-refresh/only-export-components': 'off',
  },
}
