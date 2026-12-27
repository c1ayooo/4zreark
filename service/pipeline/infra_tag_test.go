package pipeline

import "testing"

// TestTagInfraOnly infra_only 标的判定：全 infra 指纹打标，混入业务指纹或
// 无指纹不打标。判定词表在 internal/infrafp。
func TestTagInfraOnly(t *testing.T) {
	cases := []struct {
		name      string
		fps, tech []string
		want      bool
	}{
		{"全 infra 指纹", []string{"Nginx", "CloudFlareWAF"}, nil, true},
		{"infra 技术栈", nil, []string{"HAProxy"}, true},
		{"混入业务指纹", []string{"Nginx"}, []string{"WordPress"}, false},
		{"纯业务指纹", []string{"GitLab"}, nil, false},
		{"无指纹", nil, nil, false},
		{"仅空白指纹", []string{"", " "}, nil, false},
	}
	for _, c := range cases {
		a := AssetHttp{Fingerprints: c.fps, Technologies: c.tech}
		tagInfraOnly(&a)
		if a.InfraOnly != c.want {
			t.Errorf("%s: InfraOnly = %v, 期望 %v", c.name, a.InfraOnly, c.want)
		}
	}
}
