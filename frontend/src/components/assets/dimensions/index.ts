/**
 * 资产六补充维度组件（ARL-Next 12 维视图 P2 新增档，UI-DESIGN §6.10）。
 * 资产搜索页（dim 页签）与站点详情页都可复用：projectId 必带，
 * filters/onFiltersChange 可选（受控模式供宿主回写 URL，非受控自持状态）。
 */
export { default as ServiceDimension } from './ServiceDimension'
export type { ServiceFilters } from './ServiceDimension'
export { default as CertDimension } from './CertDimension'
export type { CertFilters } from './CertDimension'
export { default as FileLeakDimension } from './FileLeakDimension'
export type { FileLeakFilters } from './FileLeakDimension'
export { default as WihDimension } from './WihDimension'
export type { WihFilters } from './WihDimension'
export { default as CipDimension } from './CipDimension'
export type { CipFilters } from './CipDimension'
export { default as StatfingerDimension } from './StatfingerDimension'
export type { StatfingerFilters } from './StatfingerDimension'
