package repo

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// 外部编号（intel-module 契约 §B.3）：vuln_intel_aliases。
//
// (id_type, id_value) 是跨源归并的主键：同一漏洞在 CVE / GHSA / CNVD /
// CNNVD / QVD / EUVD 的编号都挂到同一实体下。source_key（基座 vulnmonitor
// 的原 unique_key）一旦写入就永不删除——老数据必须始终能按源键找回。
type IntelAlias struct {
	IDType  string // cve/ghsa/cnvd/cnnvd/qvd/euvd/source_key
	IDValue string
	Source  string // 首次收录来源（threatbook/nvd/ghsa/…）
}

// IntelAliasRepo 是外部编号的仓储入口（契约 §B.3）。
type IntelAliasRepo interface {
	// ReplaceAliases 全量换入（归并幂等）：intel_id 下现有别名与传入求差量，
	// 新增缺的、删除多余的非 source_key 行。
	ReplaceAliases(ctx context.Context, intelID int64, aliases []IntelAlias) error
	ListByIntelIDs(ctx context.Context, intelIDs []int64) (map[int64][]IntelAlias, error)
	ListByIntelID(ctx context.Context, intelID int64) ([]IntelAlias, error)
	// FindIntelID 归并主键查找：按 (id_type, id_value) 找既有实体；
	// 找不到返回 repo.ErrNotFound。
	FindIntelID(ctx context.Context, idType, idValue string) (int64, error)
}

type intelAliasRepo struct{ r *Repo }

func (r *Repo) IntelAliases() IntelAliasRepo { return &intelAliasRepo{r: r} }

// aliasDiff 求全量换入的差量（可离线测的纯函数）：
//
//	toAdd     传入 − 现有
//	toDelete  现有 − 传入，且永远不含 source_key 行（原 unique_key 永不删）。
//
// 键为 id_type+"\x00"+id_value，与两字段 UNIQUE 约束一一对应。
func aliasDiff(existing, incoming []IntelAlias) (toAdd, toDelete []IntelAlias) {
	key := func(a IntelAlias) string { return a.IDType + "\x00" + a.IDValue }
	existingSet := make(map[string]bool, len(existing))
	incomingSet := make(map[string]bool, len(incoming))
	for _, a := range incoming {
		incomingSet[key(a)] = true
	}
	for _, a := range existing {
		existingSet[key(a)] = true
		if !incomingSet[key(a)] && a.IDType != "source_key" {
			toDelete = append(toDelete, a)
		}
	}
	for _, a := range incoming {
		if !existingSet[key(a)] {
			toAdd = append(toAdd, a)
		}
	}
	return toAdd, toDelete
}

// ReplaceAliases 在一个事务里完成差量增删；UNIQUE(id_type, id_value) 是全局
// 的（不按 intel 隔离），并发归并撞到同一编号时 ON CONFLICT DO NOTHING 保持
// 先到先得，与 FindIntelID 的归并判定一致。
func (r *intelAliasRepo) ReplaceAliases(ctx context.Context, intelID int64, aliases []IntelAlias) error {
	if intelID <= 0 {
		return errors.New("别名 intel_id 为空")
	}
	existing, err := r.ListByIntelID(ctx, intelID)
	if err != nil {
		return err
	}
	toAdd, toDelete := aliasDiff(existing, aliases)
	if len(toAdd) == 0 && len(toDelete) == 0 {
		return nil
	}

	tx, err := r.r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	for _, a := range toAdd {
		if _, err := tx.Exec(ctx, `
			INSERT INTO vuln_intel_aliases (intel_id, id_type, id_value, source)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (id_type, id_value) DO NOTHING`,
			intelID, a.IDType, a.IDValue, a.Source); err != nil {
			return err
		}
	}
	for _, a := range toDelete {
		if _, err := tx.Exec(ctx, `
			DELETE FROM vuln_intel_aliases
			 WHERE intel_id = $1 AND id_type = $2 AND id_value = $3`,
			intelID, a.IDType, a.IDValue); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (r *intelAliasRepo) ListByIntelIDs(ctx context.Context, intelIDs []int64) (map[int64][]IntelAlias, error) {
	out := make(map[int64][]IntelAlias, len(intelIDs))
	if len(intelIDs) == 0 {
		return out, nil
	}
	rows, err := r.r.pool.Query(ctx, `
		SELECT intel_id, id_type, id_value, source
		  FROM vuln_intel_aliases
		 WHERE intel_id = ANY($1)
		 ORDER BY intel_id, id_type, id_value`, intelIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var intelID int64
		var a IntelAlias
		if err := rows.Scan(&intelID, &a.IDType, &a.IDValue, &a.Source); err != nil {
			return nil, err
		}
		out[intelID] = append(out[intelID], a)
	}
	return out, rows.Err()
}

func (r *intelAliasRepo) ListByIntelID(ctx context.Context, intelID int64) ([]IntelAlias, error) {
	rows, err := r.r.pool.Query(ctx, `
		SELECT id_type, id_value, source
		  FROM vuln_intel_aliases
		 WHERE intel_id = $1
		 ORDER BY id_type, id_value`, intelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntelAlias{}
	for rows.Next() {
		var a IntelAlias
		if err := rows.Scan(&a.IDType, &a.IDValue, &a.Source); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *intelAliasRepo) FindIntelID(ctx context.Context, idType, idValue string) (int64, error) {
	var intelID int64
	err := r.r.pool.QueryRow(ctx, `
		SELECT intel_id FROM vuln_intel_aliases
		 WHERE id_type = $1 AND id_value = $2`, idType, idValue).Scan(&intelID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return intelID, nil
}
