package project

import "testing"

func TestNormalizeRepositoryURL(t *testing.T) {
	const want = "forge.example.org/groupe/sous/app"
	for _, s := range []string{
		"https://forge.example.org/groupe/sous/app", "https://forge.example.org/groupe/sous/app.git",
		"https://forge.example.org/groupe/sous/app.git/", "HTTPS://Forge.Example.org/Groupe/Sous/App",
		"https://jeton:x@forge.example.org:443/groupe/sous/app.git", "http://forge.example.org/groupe/sous/app/",
		"git@forge.example.org:groupe/sous/app.git", "forge.example.org:/groupe/sous/app",
		"ssh://git@forge.example.org/groupe/sous/app.git", "ssh://git@forge.example.org:22/groupe/sous/app",
		" git@forge.example.org:groupe/sous/app ",
	} {
		if got, ok := NormalizeRepositoryURL(s); !ok || got != want {
			t.Errorf("%q : %q %v, attendu %q", s, got, ok, want)
		}
	}
	if got, _ := NormalizeRepositoryURL("https://forge.example.org:8443/g/app"); got != "forge.example.org:8443/g/app" {
		t.Errorf("port particulier : %q", got)
	}
	for _, s := range []string{"", "app", "groupe/app", "/srv/git/app.git", "file:///srv/git/app", "https://forge.example.org",
		"https://forge.example.org/.git", "./a:b", "git@:x", "https://forge\x00/x"} {
		if got, ok := NormalizeRepositoryURL(s); ok {
			t.Errorf("%q accepté : %q", s, got)
		}
	}
}
