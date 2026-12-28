package httpapi

import (
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"github.com/honeynet/honeynet/internal/detection"
	"github.com/honeynet/honeynet/internal/store"
	"gorm.io/datatypes"
)

const mitreMatrixMaxRows = 10000

type mitreMatrixTechnique struct {
	ID          string `json:"id"`
	NameZH      string `json:"name_zh"`
	NameEN      string `json:"name_en"`
	TacticID    string `json:"tactic_id"`
	IsSub       bool   `json:"is_sub"`
	ParentID    string `json:"parent_id,omitempty"`
	EpisodeHits int    `json:"episode_hits"`
	DossierHits int    `json:"dossier_hits"`
	RuleCount   int    `json:"rule_count"`
}

type mitreMatrixTactic struct {
	ID         string                 `json:"id"`
	NameZH     string                 `json:"name_zh"`
	NameEN     string                 `json:"name_en"`
	Order      int                    `json:"order"`
	Techniques []mitreMatrixTechnique `json:"techniques"`
}

func (a *API) getMITREMatrix(c *gin.Context) {
	db := a.db.WithContext(c.Request.Context())
	tactics := detection.MITRETactics()
	sort.Slice(tactics, func(i, j int) bool { return tactics[i].Order < tactics[j].Order })
	catalog := detection.MITRETechniques()

	ruleCounts := make(map[string]int, len(catalog))
	episodeHits := make(map[string]int, len(catalog))
	dossierHits := make(map[string]int, len(catalog))

	if db != nil && dbHasTable(db, &store.DetectionRule{}) {
		var rules []store.DetectionRule
		if err := db.Select("original_condition", "validation_error").
			Where("enabled = ? AND validation_error = ''", true).
			Find(&rules).Error; err != nil {
			fail(c, http.StatusInternalServerError, "MITRE_QUERY_FAILED", "查询检测规则映射失败")
			return
		}
		for _, r := range rules {
			meta := decodeStoredRuleExtendedMeta(r.OriginalCondition, r.ValidationError != "")
			for _, techID := range meta.MITRETechniques {
				ruleCounts[techID]++
			}
		}
	}

	if db != nil && dbHasTable(db, &store.AttackEpisode{}) {
		var epRows []struct {
			MITRETechniques datatypes.JSON
		}
		q := db.Model(&store.AttackEpisode{}).Select("mitre_techniques")
		if dID := queryDomainFilter(c); dID != "" {
			q = q.Where("network_domain_id = ?", dID)
		}
		if err := q.Order("last_seen_at DESC").Limit(mitreMatrixMaxRows).Find(&epRows).Error; err != nil {
			fail(c, http.StatusInternalServerError, "MITRE_QUERY_FAILED", "查询攻击事件映射失败")
			return
		}
		for _, row := range epRows {
			for _, techID := range decodeStoredStringSlice(row.MITRETechniques) {
				episodeHits[techID]++
			}
		}
	}

	if db != nil && dbHasTable(db, &store.AttackerDossier{}) {
		var dRows []struct {
			MITRETechniques datatypes.JSON
		}
		if err := db.Model(&store.AttackerDossier{}).
			Select("mitre_techniques").
			Where("status <> ?", "archived").
			Order("last_seen_at DESC").
			Limit(mitreMatrixMaxRows).
			Find(&dRows).Error; err != nil {
			fail(c, http.StatusInternalServerError, "MITRE_QUERY_FAILED", "查询攻击者档案映射失败")
			return
		}
		for _, row := range dRows {
			for _, techID := range decodeStoredStringSlice(row.MITRETechniques) {
				dossierHits[techID]++
			}
		}
	}

	byTactic := make(map[string][]mitreMatrixTechnique, len(tactics))
	covered := 0
	for _, tech := range catalog {
		rc := ruleCounts[tech.ID]
		eh := episodeHits[tech.ID]
		dh := dossierHits[tech.ID]
		if rc > 0 || eh > 0 || dh > 0 {
			covered++
		}
		byTactic[tech.TacticID] = append(byTactic[tech.TacticID], mitreMatrixTechnique{
			ID:          tech.ID,
			NameZH:      tech.NameZH,
			NameEN:      tech.NameEN,
			TacticID:    tech.TacticID,
			IsSub:       tech.IsSub,
			ParentID:    tech.ParentID,
			EpisodeHits: eh,
			DossierHits: dh,
			RuleCount:   rc,
		})
	}

	outTactics := make([]mitreMatrixTactic, 0, len(tactics))
	for _, tactic := range tactics {
		techs := byTactic[tactic.ID]
		if techs == nil {
			techs = []mitreMatrixTechnique{}
		}
		outTactics = append(outTactics, mitreMatrixTactic{
			ID:         tactic.ID,
			NameZH:     tactic.NameZH,
			NameEN:     tactic.NameEN,
			Order:      tactic.Order,
			Techniques: techs,
		})
	}

	ok(c, gin.H{
		"tactics":            outTactics,
		"total_techniques":   len(catalog),
		"covered_techniques": covered,
	})
}
