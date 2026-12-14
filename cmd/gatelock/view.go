package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"gatelock/internal/history"
	"gatelock/internal/shell"
	"gatelock/internal/vault"
)

// The pages of the main window besides the vaults', whose ids are
// pageVault of their names.
const (
	pageActivities = "activities"
	pageSetup      = "setup"
)

func pageVault(name string) string { return "vault/" + name }

// viewState is what the main window shows, beyond the vaults and the
// activities.
type viewState struct {
	page string
	// entered is the page last shown, so that a page can tell it is
	// entered; "" while the window is closed.
	entered    string
	vaults     []vault.Vault
	activities []history.Activity
	running    int
	// activityViews are the activities the user has opened, by id.
	activityViews map[string]*activityView
	toast         string // shown in the next frame
	// clearing is set while the user is asked to clear the ended activities.
	clearing bool
	// deleteActivity is the id of the activity to be deleted once the user
	// confirms, while deletingActivity.
	deleteActivity   string
	deletingActivity bool

	sidebarHidden bool
	// headerInset is how far the pages' headers keep from the left.
	headerInset float32

	// The vault page: the values shown, of revealedVault. revealGen
	// changes as they are hidden, so that a reveal under way then shows
	// nothing.
	revealed      map[string]string
	revealedVault string
	revealGen     int
	// form is the row of the env list being typed in, if any.
	form envForm
	// deleteKey is to be deleted once the user confirms, while deleting.
	deleteKey string
	deleting  bool
	// envFile caches the status of the current vault's attached .env file.
	envFile envFileState
	// importing is the selective .env import dialog's state; importBusy and
	// importGen live outside the form so dismissing or closing cannot allow
	// concurrent commits or let an older completion touch a newer dialog.
	importing  importForm
	importBusy bool
	importGen  int
	// imported lists the keys of importedFrom, a .env file the user may
	// remove now, while askRemove.
	imported     []string
	importedFrom string
	importedRaw  []byte
	importedInfo os.FileInfo
	importedRefs []string
	askRemove    bool

	creating      bool
	create        createForm
	vaultSettings bool
	settings      settingsForm
	// deleteVault is to be deleted once the user confirms, while deletingVault.
	deleteVault   string
	deletingVault bool

	setup setupState
}

// policies are the choices of how long an authorization lasts, as a
// segmented control shows them.
var policies = []vault.PolicyMode{vault.Every, vault.TTL, vault.Session}

var ttls = []struct {
	label string
	d     time.Duration
}{{"5 minutes", 5 * time.Minute}, {"15 minutes", 15 * time.Minute}, {"1 hour", time.Hour}, {"8 hours", 8 * time.Hour}}

func ttlLabels() []string {
	var out []string
	for _, t := range ttls {
		out = append(out, t.label)
	}
	return out
}

func policyOf(mode int, ttl string) vault.Policy {
	p := vault.Policy{Mode: policies[mode]}
	if p.Mode == vault.TTL {
		p.TTL = ttls[1].d
		for _, t := range ttls {
			if t.label == ttl {
				p.TTL = t.d
			}
		}
	}
	return p
}

func describePolicy(p vault.Policy) string {
	switch p.Mode {
	case vault.TTL:
		for _, t := range ttls {
			if t.d == p.TTL {
				return "Asks once every " + t.label
			}
		}
		return "Asks once every " + p.TTL.String()
	case vault.Session:
		return "Asks once until Gatelock quits"
	}
	return "Asks every time"
}

func (a *app) mainView(c *ui.Context) {
	setTheme(c)
	t := c.Theme()
	v := &a.view
	if v.toast != "" {
		c.Toast(v.toast)
		v.toast = ""
	}
	if v.entered != v.page {
		v.entered = v.page
		if v.page == pageSetup {
			a.checkReach()
		} else if strings.HasPrefix(v.page, "vault/") {
			name := strings.TrimPrefix(v.page, "vault/")
			for _, vt := range v.vaults {
				if vt.Name == name {
					a.inspectEnvFile(vt.EnvFile)
					break
				}
			}
		}
	}
	if c.Shortcut(ui.Cmd, ui.KeyB) {
		v.sidebarHidden = !v.sidebarHidden
	}
	bar := c.TitleBar()
	row := ui.Row(c).Fill().AlignItems(ui.Stretch).Background(t.Background)
	shown := row.Animate("sidebar", b2f(!v.sidebarHidden), 250*time.Millisecond)
	row.Children(func() {
		// The sidebar slides out to the left as it hides.
		w := sidebarWidth * shown
		ui.Row(c).Width(w).Shrink(0).AlignItems(ui.Stretch).Clip().Children(func() {
			ui.Column(c).Width(sidebarWidth).Shrink(0).Margin(0, 0, 0, w-sidebarWidth).Background(t.Surface).
				Children(func() { a.sidebar(c) })
		})
		if w > 0 {
			ui.Box(c).Width(1).Shrink(0).Background(t.Border)
		}
		// Hidden, the sidebar leaves the headers' room for the window
		// controls and the toggle.
		v.headerInset = t.Space(5) + (1-shown)*(bar.Left+36)
		ui.Column(c.Key(v.page)).Grow(1).MinWidth(0).Children(func() {
			switch {
			case v.page == pageSetup:
				a.setupPage(c)
			case strings.HasPrefix(v.page, "vault/"):
				a.vaultPage(c, strings.TrimPrefix(v.page, "vault/"))
			default:
				a.activitiesPage(c)
			}
		})
	})
	label := "Hide Sidebar"
	if v.sidebarHidden {
		label = "Show Sidebar"
	}
	// Beside the window controls, where it stays as the sidebar hides.
	if iconButton(c, "sidebar", sidebarIcon, label).Absolute().Left(bar.Left + 8).Top((titleBand - 26) / 2).Clicked() {
		v.sidebarHidden = !v.sidebarHidden
	}
	a.createDialog(c)
	a.deleteDialog(c)
}

const sidebarWidth = 220

func b2f(b bool) float32 {
	if b {
		return 1
	}
	return 0
}

// titleBand is the height of the band along the top that the window
// controls sit in, the sidebar's top and the pages' headers.
const titleBand = 44

func (a *app) sidebar(c *ui.Context) {
	t := c.Theme()
	v := &a.view
	ui.Box(c).Height(titleBand).Shrink(0).DragWindow()
	ui.Sidebar(c, &v.page, func() {
		item(c, pageActivities, activitiesIcon, "Activities", v.page, func(bool) {
			if v.running > 0 {
				ui.Text(c, fmt.Sprint(v.running)).FontSize(t.FontSize - 1).TextColor(t.Accent).FontWeight(600)
			}
		})
		item(c, pageSetup, setupIcon, "Setup", v.page, nil)
		ui.Row(c.Key("vaults")).Height(28).AlignItems(ui.Center).Padding(0, t.Space(1), 0, t.Space(2)).
			Margin(t.Space(3), 0, 0, 0).Shrink(0).Children(func() {
			ui.Text(c, "Vaults").FontSize(t.FontSize - 1).FontWeight(600).TextColor(t.TextMuted).Grow(1)
			if iconButton(c, "new", plusIcon, "New Vault").Clicked() {
				v.create = createForm{keychain: true, ttl: ttls[1].label}
				v.creating = true
			}
		})
		for _, vt := range v.vaults {
			item(c.Key(vt.Name), pageVault(vt.Name), a.vaultIcon(vt), vt.Name, v.page, func(hovered bool) {
				// Shown while hovered, so as not to crowd the list, and over
				// the item, which it would otherwise make taller.
				if !hovered {
					return
				}
				ui.Box(c).Absolute().Right(t.Space(1)).Top(0).Bottom(0).Center().Children(func() {
					if iconButton(c, "delete", trashIcon, "Delete "+vt.Name+"…").Clicked() {
						v.deleteVault, v.deletingVault = vt.Name, true
					}
				})
			})
		}
		if len(v.vaults) == 0 {
			ui.Text(c, "None yet").FontSize(t.FontSize-1).TextColor(t.TextMuted).Padding(t.Space(1), t.Space(2))
		}
	}).Grow(1).Label("Pages").Padding(0, t.Space(2))
}

// item is a sidebar item, shown when chosen on a darker ground rather
// than the accent, with what trailing builds after its label, told
// whether the item is hovered. Its icon is drawn over a blank one, in the
// accent, since SidebarItem tints its own for the accent ground.
func item(c *ui.Context, id string, icon *ui.SVG, label, chosen string, trailing func(hovered bool)) {
	t := c.Theme()
	// Tall enough for an iconButton, with room around it.
	e := ui.SidebarItem(c, id, blankIcon, label).Height(32)
	if id == chosen {
		e.Background(t.SurfacePressed).TextColor(t.Text)
	}
	e.Children(func() {
		ui.Box(c).Absolute().Left(t.Space(2)).Top(0).Bottom(0).Center().Children(func() {
			ui.Icon(c, icon).Size(16, 16).TextColor(t.Accent)
		})
		if trailing != nil {
			trailing(e.Hovered())
		}
	})
}

// header heads a page along the window's top:
// the page's icon and title, what it is about, and its actions at the
// right. It drags the window as a title bar would.
func (a *app) header(c *ui.Context, icon *ui.SVG, title, subtitle string, actions func()) {
	t := c.Theme()
	ui.Row(c).Height(titleBand).Shrink(0).AlignItems(ui.Stretch).Gap(t.Space(2)).Padding(0, t.Space(3), 0, 0).Children(func() {
		// The actions stay out of what drags the window, which would take
		// their clicks.
		ui.Row(c).Grow(1).MinWidth(0).AlignItems(ui.Center).Gap(t.Space(2)).Padding(0, 0, 0, a.view.headerInset).DragWindow().Children(func() {
			ui.Icon(c, icon).Size(15, 15).TextColor(t.Accent)
			ui.Text(c, title).Bold().SingleLine().Shrink(0)
			if subtitle != "" {
				ui.Text(c, subtitle).TextColor(t.TextMuted).SingleLine().Shrink(1).MinWidth(0)
			}
		})
		if actions != nil {
			ui.Row(c).AlignItems(ui.Center).Gap(t.Space(2)).Shrink(0).Children(actions)
		}
	})
}

func card(c *ui.Context, fn func()) {
	t := c.Theme()
	ui.Column(c).Shrink(0).Padding(t.Space(1), t.Space(4)).Border(1, t.Border).Radius(t.Space(2)).Children(fn)
}

// background runs fn off the main thread, then done with its error on it.
func (a *app) background(fn func() error, done func(error)) {
	go func() {
		err := fn()
		mygo.RunOnMain(func() {
			done(err)
			a.refresh()
		})
	}()
}

// report shows err, unless it is the user declining.
func (a *app) report(err error) {
	if err != nil && !errors.Is(err, vault.ErrDenied) {
		a.view.toast = err.Error()
	}
}

// --- Vaults ---

func (a *app) vaultPage(c *ui.Context, name string) {
	t := c.Theme()
	v := &a.view
	var vt vault.Vault
	found := false
	for _, n := range v.vaults {
		if n.Name == name {
			vt, found = n, true
		}
	}
	if !found {
		v.page = pageActivities
		return
	}
	if v.revealedVault != name {
		v.revealed, v.revealedVault = nil, name
	}
	if v.envFile.path != vt.EnvFile {
		a.inspectEnvFile(vt.EnvFile)
	}
	keychain := "passphrase typed each time"
	if vt.Keychain {
		keychain = "passphrase in the Keychain"
		if _, paired := a.remote.paired(); paired && vt.Remote {
			keychain += ", commands asked in Telegram too"
		}
	}
	a.header(c, a.vaultIcon(vt), vt.Name, describePolicy(vt.Policy)+", "+keychain, func() {
		if iconButton(c, "add", plusIcon, "Add Env…").Clicked() {
			v.form = envForm{open: true, mask: true}
		}
		label, ic := "Show Values", eyeIcon
		if v.revealed != nil {
			label, ic = "Hide Values", eyeOffIcon
		}
		if iconButton(c, "reveal", ic, label).Clicked() {
			if v.revealed != nil {
				a.hideValues()
			} else {
				a.reveal(name)
			}
		}
		if !a.open(vt) {
			iconButton(c, "lock", lockIcon, "Locked").Disabled(true)
		} else {
			label := "Lock Now"
			if vt.Unlocked && !vt.Expires.IsZero() {
				label += ", unlocked until " + vt.Expires.Format("15:04")
			}
			if iconButton(c, "lock", unlockIcon, label).Clicked() {
				a.lock(name)
				a.refresh()
				v.toast = name + " is locked"
			}
		}
		// Import and export share one button, whose menu names the
		// direction, which an arrow alone leaves to be guessed.
		iconButton(c, "dotenv", fileIcon, ".env File").Menu(func(m *ui.Menu) {
			if m.Item("Import from .env…").Chosen() {
				a.importDotenv(name)
			}
			if m.Item("Export to .env…").Chosen() {
				a.exportDotenv(name)
			}
			if m.Item("Export to .env.example…").Chosen() {
				a.exportExample(vt)
			}
		})
		if iconButton(c, "settings", settingsIcon, "Settings…").Clicked() {
			v.settings = settingsFormOf(vt)
			v.vaultSettings = true
		}
	})
	ui.Scroll(c).Grow(1).Children(func() {
		ui.Column(c).Padding(t.Space(1), t.Space(5), t.Space(5), t.Space(5)).Gap(t.Space(4)).Children(func() {
			ui.Text(c, "Run a command with these env:").TextColor(t.TextMuted).FontSize(t.FontSize - 1)
			ui.Text(c, "gatelock run "+name+" -- <command> [args...]").Font("monospace").Selectable().
				Padding(t.Space(2), t.Space(3)).Background(t.Surface).Radius(t.Space(1.5))
			if vt.EnvFile != "" {
				a.envFileBar(c, vt)
			}
			card(c, func() {
				adding := v.form.open && v.form.from == ""
				if len(vt.Envs) == 0 && !adding {
					ui.Text(c, "No env yet. Add one with +, or import a .env file.").TextColor(t.TextMuted).Padding(t.Space(3), 0)
				}
				for i, e := range vt.Envs {
					if i > 0 {
						ui.Divider(c)
					}
					if v.form.open && v.form.from == e.Key {
						a.envFormRow(c, name)
					} else {
						a.envRow(c, name, e)
					}
				}
				if adding {
					if len(vt.Envs) > 0 {
						ui.Divider(c)
					}
					a.envFormRow(c, name)
				}
			})
		})
	})
	a.envDialogs(c, name)
	a.settingsDialog(c, vt)
}

// open is whether the vault is unlocked, or its values are shown: so
// that it never shows locked with its values in the clear, as under
// Every, which is never kept unlocked.
func (a *app) open(vt vault.Vault) bool {
	return vt.Unlocked || a.view.revealed != nil && a.view.revealedVault == vt.Name
}

// vaultIcon is a lock, open while the vault is.
func (a *app) vaultIcon(vt vault.Vault) *ui.SVG {
	if a.open(vt) {
		return unlockIcon
	}
	return lockIcon
}

func (a *app) envRow(c *ui.Context, name string, e vault.Env) {
	t := c.Theme()
	v := &a.view
	value, shown := v.revealed[e.Key]
	edit := func() {
		// The value shown, if it is, to edit rather than type anew.
		v.form = envForm{open: true, from: e.Key, key: e.Key, value: value, was: value, mask: e.Sensitive}
	}
	envMenu := func(includeEdit bool) func(*ui.Menu) {
		return func(m *ui.Menu) {
			if includeEdit {
				if m.Item("Edit").Chosen() {
					edit()
				}
				m.Separator()
			}
			if m.Item("Use in commands").Checked(!e.Disabled).Chosen() {
				a.report(a.vaults.SetDisabled(name, e.Key, !e.Disabled))
				a.refresh()
			}
			if m.Item("Mask in output").Checked(e.Sensitive).Chosen() {
				a.report(a.vaults.SetSensitive(name, e.Key, !e.Sensitive))
				a.refresh()
			}
			m.Separator()
			if m.Item("Delete…").Danger().Chosen() {
				v.deleteKey, v.deleting = e.Key, true
			}
		}
	}
	// A disabled env is dimmed, as commands go without it.
	textColor := t.Text
	if e.Disabled {
		textColor = t.TextMuted
	}
	ui.Column(c.Key(e.Key)).ContextMenu(envMenu(true)).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Gap(t.Space(3)).Padding(t.Space(2), 0).Children(func() {
			keyColumn(ui.Row(c)).Children(func() {
				// The tooltip shows the whole key, which the column may cut short.
				if copyable(c, "key", "Copy "+e.Key, e.Key+"\nClick to copy", func() {
					ui.Text(c, e.Key).Font("monospace").Bold().SingleLine().MinWidth(0).TextColor(textColor)
				}).Clicked() {
					mygo.Clipboard.WriteText(e.Key)
					v.toast = "Copied the key " + e.Key
				}
			})
			ui.Row(c).Grow(1).MinWidth(0).Children(func() {
				if !shown {
					ui.Text(c, "••••••••").TextColor(t.TextMuted).Padding(0, copyInset(c))
					return
				}
				if copyable(c, "value", "Copy the value of "+e.Key, "Click to copy", func() {
					ui.Text(c, value).Font("monospace").SingleLine().MinWidth(0).TextColor(textColor)
				}).Clicked() {
					a.copyValue(e.Key, value)
				}
			})
			tag := func(text, tip string) {
				ui.Text(c, text).FontSize(t.FontSize-2).TextColor(t.TextMuted).
					Padding(1, t.Space(2)).Background(t.Text.Alpha(0.06)).Radius(t.Space(1)).
					Shrink(0).Tooltip(tip)
			}
			if !e.Sensitive || e.Disabled {
				ui.Row(c).AlignItems(ui.Center).Gap(t.Space(1.5)).Shrink(0).Children(func() {
					if !e.Sensitive {
						tag("Unmasked", "Value is not masked in commands' output")
					}
					if e.Disabled {
						tag("Off", "Not given to commands run with this vault")
					}
				})
			}
			ui.Row(c).AlignItems(ui.Center).Gap(t.Space(1)).Shrink(0).Children(func() {
				if iconButton(c, "edit", editIcon, "Edit").Clicked() {
					edit()
				}
				iconButton(c, "more", moreIcon, "More").Label("More for " + e.Key).Menu(envMenu(false))
			})
		})
		// Under the row, which has no room for it in a narrow window.
		if shown && e.Sensitive && len(value) < 4 {
			ui.Text(c, "Short: masks may hit other output").FontSize(t.FontSize-2).TextColor(t.Warning).Padding(0, 0, t.Space(2), copyInset(c))
		}
	})
}

// keyColumn sizes the keys' column of the env list, in a row and in the
// form alike, so that they line up: a share of the row, so that a wider
// window shows more of a long key.
func keyColumn(e ui.Element) ui.Element { return e.WidthPercent(35).MinWidth(160).Shrink(0) }

// envForm is a row of the env list the user types in: a new env, or the
// env from while editing, whose key and value may change.
type envForm struct {
	open bool
	// from is the key of the env edited, "" while adding.
	from       string
	key, value string
	// was is the value shown when editing began, "" if hidden; typed is
	// whether the value was typed in since. The value is saved if typed
	// in, so that it may be emptied, and changed from was.
	was   string
	typed bool
	mask  bool
	// submit is set by Enter in the value, between frames.
	submit bool
}

// envFormRow is the form's row, laid out as the others: Enter adds or
// saves, Shift+Enter breaks the value's line, and Escape leaves it.
func (a *app) envFormRow(c *ui.Context, name string) {
	t := c.Theme()
	f := &a.view.form
	editing := f.from != ""
	key := strings.TrimSpace(f.key)
	// Another env's key, whose value adding replaces, and which editing
	// can't take.
	taken := key != f.from && a.hasEnv(name, key)
	if c.Shortcut(0, ui.KeyEscape) {
		f.open = false
		return
	}
	submit := f.submit
	f.submit = false
	// At the top, so that the key and the buttons stay by the value's first
	// line as it grows.
	ui.Row(c.Key("form")).AlignItems(ui.Start).Gap(t.Space(3)).Padding(t.Space(2), 0).Children(func() {
		k := keyColumn(ui.TextInput(c.Key("key"), &f.key).Placeholder("KEY").Font("monospace").Label("Key"))
		if !editing {
			k.AutoFocus()
		}
		submit = submit || k.Submitted()
		placeholder := "Value"
		if editing && f.was == "" && !f.typed {
			placeholder = "Unchanged"
		}
		// MinHeight(0): a text area is otherwise three lines high at least.
		value := ui.TextArea(c.Key("value"), &f.value).Lines(1, 6).MinHeight(0).Font("monospace").Placeholder(placeholder).Grow(1).MinWidth(0).Label("Value").
			OnTextKey(func(k ui.TextKey) bool {
				if k.Key != ui.KeyEnter || k.Mods != 0 {
					return false
				}
				f.submit = true
				return true
			})
		if editing {
			value.AutoFocus()
		}
		if value.Changed() {
			f.typed = true
		}
		ui.Row(c).AlignItems(ui.Center).Gap(t.Space(3)).Shrink(0).Children(func() {
			ui.Text(c, "Mask").FontSize(t.FontSize - 1).TextColor(t.TextMuted)
			toggle(c.Key("mask"), &f.mask).Label("Mask in output").Tooltip("Mask its value in commands' output")
			label := "Add"
			if editing {
				label = "Save"
			}
			if iconButton(c, "submit", checkIcon, label).Disabled(key == "" || editing && taken).Clicked() {
				submit = true
			}
			if iconButton(c, "cancel", closeIcon, "Cancel").Clicked() {
				f.open = false
			}
		})
	})
	if taken {
		message := key + " is there already: adding replaces its value."
		if editing {
			message = key + " is there already."
		}
		ui.Text(c, message).FontSize(t.FontSize-1).TextColor(t.Warning).Padding(0, 0, t.Space(2), 0)
	}
	if !submit || key == "" || editing && taken {
		return
	}
	var err error
	if editing && key != f.from {
		err = a.vaults.RenameEnv(name, f.from, key)
		if err == nil {
			if r := a.view.revealed; r != nil {
				if value, ok := r[f.from]; ok {
					r[key] = value
					delete(r, f.from)
				}
			}
			// So that the row stays, should saving the rest fail.
			f.from = key
		}
	}
	// Emptied, a hidden value is saved empty; left alone, it is kept.
	write := !editing || f.typed && (f.value != f.was || f.was == "")
	if err == nil && write {
		err = a.vaults.SetEnv(name, key, []byte(f.value))
	}
	if err == nil {
		err = a.vaults.SetSensitive(name, key, f.mask)
	}
	if err != nil {
		a.view.toast = err.Error()
		// The list, renamed already, so that the row stays to try again.
		a.refresh()
		return
	}
	if write && a.view.revealed != nil {
		a.view.revealed[key] = f.value
	}
	*f = envForm{}
	a.refresh()
}

func (a *app) clearAskRemove() {
	v := &a.view
	v.askRemove = false
	v.imported = nil
	v.importedFrom = ""
	v.importedRaw = nil
	v.importedInfo = nil
	v.importedRefs = nil
}

func (a *app) envDialogs(c *ui.Context, name string) {
	v := &a.view
	a.importDialog(c)
	if confirmDialog(c, &v.deleting, "Delete "+v.deleteKey+"?", "Its value is deleted from "+name+".", "Cancel", "Delete") {
		a.report(a.vaults.DeleteEnv(name, v.deleteKey))
		delete(v.revealed, v.deleteKey)
		a.refresh()
	}
	// The question comes first, as a long list of keys scrolls.
	var message string
	if v.askRemove {
		message = fmt.Sprintf("Delete %s, so that the values are no longer in the clear?\n\nImported %s: %s.",
			v.importedFrom, plural(len(v.imported), "env", "env"), strings.Join(v.imported, ", "))
		if len(v.importedRefs) > 0 {
			message += "\n\nAttached as env file to: " + strings.Join(v.importedRefs, ", ") + " (will be detached)."
		}
	}
	wasAskRemove := v.askRemove
	if confirmDialog(c, &v.askRemove, "Delete the .env file?", message, "Keep It", "Delete") {
		a.removeImportedFile()
	} else if wasAskRemove && !v.askRemove {
		a.clearAskRemove()
	}
}

// canonicalPath resolves symlinks when possible so symlinks to the same file
// match, while distinct hard links stay independent.
func canonicalPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(path)
}

type envFileRef struct {
	name string
	path string
}

func envFileRefs(vaults []vault.Vault, path string) []envFileRef {
	if path == "" {
		return nil
	}
	want := canonicalPath(path)
	var refs []envFileRef
	for _, vt := range vaults {
		if vt.EnvFile != "" && canonicalPath(vt.EnvFile) == want {
			refs = append(refs, envFileRef{name: vt.Name, path: vt.EnvFile})
		}
	}
	return refs
}

func vaultsUsingEnvFile(vaults []vault.Vault, path string) []string {
	refs := envFileRefs(vaults, path)
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = r.name
	}
	return names
}

func (a *app) removeImportedFile() {
	v := &a.view
	path, origRaw, origInfo := v.importedFrom, v.importedRaw, v.importedInfo
	a.clearAskRemove()
	if origInfo == nil {
		v.toast = "Left " + shortPath(path) + " untouched: file snapshot unavailable"
		return
	}
	winWasNil := a.win == nil
	rollback := func(detached []envFileRef) string {
		var failed []string
		for _, d := range detached {
			if _, err := a.vaults.ReplaceEnvFile(d.name, "", d.path); err != nil {
				failed = append(failed, d.name)
			}
		}
		if len(failed) > 0 {
			return " (failed to restore env file on " + strings.Join(failed, ", ") + ")"
		}
		return ""
	}
	work := func() string {
		// Verify before detaching so an already-modified file is untouched.
		curRaw, curInfo, err := readFileSnapshot(path)
		if err != nil || !os.SameFile(origInfo, curInfo) || !bytes.Equal(curRaw, origRaw) {
			return "Left " + shortPath(path) + " untouched: the file changed since import"
		}
		// Detach each matching vault atomically under the store lock so a
		// concurrent change to another env file is never overwritten.
		refs := envFileRefs(a.vaults.Vaults(), path)
		detached := make([]envFileRef, 0, len(refs))
		for _, r := range refs {
			changed, err := a.vaults.ReplaceEnvFile(r.name, r.path, "")
			if err != nil {
				return "Could not detach " + shortPath(path) + " from " + r.name + ": " + err.Error() + rollback(detached)
			}
			if changed {
				detached = append(detached, r)
			}
		}
		// Re-verify right before os.Remove to minimize the TOCTOU window.
		curRaw, curInfo, err = readFileSnapshot(path)
		if err != nil || !os.SameFile(origInfo, curInfo) || !bytes.Equal(curRaw, origRaw) {
			return "Left " + shortPath(path) + " untouched: the file changed since import" + rollback(detached)
		}
		if err := os.Remove(path); err != nil {
			return err.Error() + rollback(detached)
		}
		return "Deleted " + path
	}
	finish := func(toast string) {
		if winWasNil || a.win != nil {
			a.view.toast = toast
		}
		a.refresh()
	}
	if winWasNil {
		finish(work())
		return
	}
	go func() {
		toast := work()
		mygo.RunOnMain(func() { finish(toast) })
	}()
}

// envFileState caches the result of inspecting a vault's attached .env file.
type envFileState struct {
	gen  int
	path string
	keys []string
	err  string
}

func (a *app) envFileBar(c *ui.Context, vt vault.Vault) {
	t := c.Theme()
	s := &a.view.envFile
	iconColor := t.TextMuted
	if s.err != "" {
		iconColor = t.Danger
	}
	copyPath := func() {
		mygo.Clipboard.WriteText(vt.EnvFile)
		a.view.toast = "Copied " + shortPath(vt.EnvFile)
	}
	fileMenu := func(m *ui.Menu) {
		if s.err == "" {
			if m.Item("Show in Finder").Chosen() {
				go mygo.Shell.ShowItemInFolder(vt.EnvFile)
			}
		}
		if m.Item("Copy Path").Chosen() {
			copyPath()
		}
		m.Separator()
		if m.Item("Change File…").Chosen() {
			a.chooseEnvFile(vt.Name)
		}
		if m.Item("Detach").Chosen() {
			a.report(a.vaults.SetEnvFile(vt.Name, ""))
			a.refresh()
		}
	}
	ui.Row(c.Key("envfile")).AlignItems(ui.Center).Gap(t.Space(2.5)).
		Padding(t.Space(2), t.Space(3)).Border(1, t.Border).Radius(t.Space(2)).ContextMenu(fileMenu).Children(func() {
		ui.Icon(c, fileIcon).Size(15, 15).TextColor(iconColor).Shrink(0)
		ui.Column(c).Grow(1).MinWidth(0).Gap(t.Space(0.5)).Children(func() {
			ui.Row(c).AlignItems(ui.Center).Gap(t.Space(1.5)).MinWidth(0).Children(func() {
				ui.Text(c, "Env file").FontSize(t.FontSize - 1).FontWeight(600).TextColor(t.TextMuted).Shrink(0)
				if copyable(c, "path", "Copy env file path", vt.EnvFile+"\nClick to copy", func() {
					ui.Text(c, shortPath(vt.EnvFile)).Font("monospace").FontSize(t.FontSize - 1).SingleLine().MinWidth(0)
				}).Clicked() {
					copyPath()
				}
			})
			if s.err != "" {
				ui.Text(c, s.err).FontSize(t.FontSize - 2).TextColor(t.Danger).SingleLine().MinWidth(0).Tooltip(s.err)
			} else {
				overridden := 0
				for _, k := range s.keys {
					for _, e := range vt.Envs {
						if e.Key == k && !e.Disabled {
							overridden++
							break
						}
					}
				}
				summary := plural(len(s.keys), "var", "vars") + " loaded as defaults before this vault"
				if overridden > 0 {
					summary += fmt.Sprintf(" · %d overridden by vault", overridden)
				}
				ui.Text(c, summary).FontSize(t.FontSize - 2).TextColor(t.TextMuted).SingleLine().MinWidth(0)
			}
		})
		ui.Row(c).AlignItems(ui.Center).Gap(t.Space(1)).Shrink(0).Children(func() {
			if s.err == "" {
				if iconButton(c, "copy", copyIcon, "Copy Path").Clicked() {
					copyPath()
				}
			} else {
				if ui.Button(c, "Choose…").Clicked() {
					a.chooseEnvFile(vt.Name)
				}
			}
			iconButton(c, "more", moreIcon, "More").Label("Env file options").Menu(fileMenu)
		})
	})
}

func (a *app) inspectEnvFile(path string) {
	s := &a.view.envFile
	s.gen++
	gen := s.gen
	s.path, s.keys, s.err = path, nil, ""
	if path == "" {
		return
	}
	apply := func(values map[string]string, err error) {
		if s.gen != gen {
			return
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				s.err = "File not found"
			} else {
				s.err = err.Error()
			}
			return
		}
		s.keys = slices.Sorted(maps.Keys(values))
	}
	if a.win == nil {
		values, err := vault.ReadEnvFile(path)
		apply(values, err)
		return
	}
	go func() {
		values, err := vault.ReadEnvFile(path)
		mygo.RunOnMain(func() {
			apply(values, err)
			if a.win != nil {
				a.win.Invalidate()
			}
		})
	}()
}

func (a *app) chooseEnvFile(name string) {
	win := a.win
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:          win,
			Title:           "Attach .env File",
			Message:         "Choose a plain-text .env file to load as defaults before " + name + "'s secrets.",
			ButtonLabel:     "Attach",
			ShowHiddenFiles: true,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		path := paths[0]
		err = a.vaults.SetEnvFile(name, path)
		mygo.RunOnMain(func() {
			if err != nil {
				a.view.toast = err.Error()
				return
			}
			a.inspectEnvFile(path)
			a.refresh()
		})
	}()
}

func shortPath(path string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return path
	}
	if path == home {
		return "~"
	}
	if strings.HasPrefix(path, home+string(os.PathSeparator)) {
		return "~" + path[len(home):]
	}
	return path
}

func (a *app) hasEnv(name, key string) bool {
	for _, n := range a.view.vaults {
		if n.Name == name {
			for _, e := range n.Envs {
				if e.Key == key {
					return true
				}
			}
		}
	}
	return false
}

// lock forgets the authorization of a vault, or of all of them with
// "", and hides the values shown.
func (a *app) lock(name string) {
	if name == "" {
		a.vaults.LockAll()
	} else {
		a.vaults.Lock(name)
	}
	a.hideValues()
}

// hideValues hides the values shown, and those a reveal under way would.
func (a *app) hideValues() {
	a.view.revealed = nil
	a.view.revealGen++
}

// reveal asks for the vault's values, to show them.
func (a *app) reveal(name string) {
	gen := a.view.revealGen
	var secrets []vault.Secret
	a.background(func() (err error) {
		secrets, err = a.vaults.Resolve(context.Background(), name, "show the values of "+name)
		return err
	}, func(err error) {
		if err != nil {
			a.report(err)
			return
		}
		if a.view.revealedVault == name && a.view.revealGen == gen {
			a.view.revealed = map[string]string{}
			for _, s := range secrets {
				a.view.revealed[s.Key] = string(s.Value)
			}
		}
	})
}

// clipboardTTL is how long a value copied stays on the clipboard.
const clipboardTTL = time.Minute

// copyValue puts an env's value on the clipboard, and takes it off after
// clipboardTTL unless something else replaced it.
func (a *app) copyValue(key, value string) {
	mygo.Clipboard.WriteText(value)
	a.view.toast = "Copied " + key + ". The clipboard clears in a minute."
	time.AfterFunc(clipboardTTL, func() {
		if mygo.Clipboard.ReadText() == value {
			mygo.Clipboard.Clear()
		}
	})
}

// exportDotenv asks where to write the vault's env as a .env file,
// then for the user's authorization, and writes it.
func (a *app) exportDotenv(name string) {
	go func() {
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:          a.win,
			Title:           "Export " + name,
			DefaultPath:     ".env." + name,
			ButtonLabel:     "Export",
			Message:         "The file holds the values of " + name + " in the clear, readable only by you.",
			ShowHiddenFiles: true,
		})
		if err != nil || path == "" {
			return
		}
		secrets, err := a.vaults.Resolve(context.Background(), name, "export the values of "+name)
		if err == nil {
			err = writePrivateFile(path, vault.Dotenv(secrets))
		}
		mygo.RunOnMain(func() {
			if err != nil {
				a.report(err)
			} else {
				a.view.toast = "Exported " + plural(len(secrets), "env", "env") + " to " + path
			}
			a.refresh()
		})
	}()
}

// exportExample asks where to write the vault's keys as a .env.example,
// with no values, and writes it. Keys are not secret, so nothing is asked.
func (a *app) exportExample(vt vault.Vault) {
	go func() {
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:          a.win,
			Title:           "Export " + vt.Name + " as an Example",
			DefaultPath:     ".env.example",
			ButtonLabel:     "Export",
			Message:         "The file lists the keys of " + vt.Name + ", without their values.",
			ShowHiddenFiles: true,
		})
		if err != nil || path == "" {
			return
		}
		err = os.WriteFile(path, vault.DotenvExample(vt.Envs), 0o644)
		mygo.RunOnMain(func() {
			if err != nil {
				a.report(err)
			} else {
				a.view.toast = "Exported " + plural(len(vt.Envs), "key", "keys") + " to " + path
			}
		})
	}()
}

// writePrivateFile replaces the file at path with data, readable and
// writable only by the user, even if it was not.
func writePrivateFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// importForm is the dialog choosing which keys from a .env file to import.
type importForm struct {
	open     bool
	vault    string
	path     string
	raw      []byte
	info     os.FileInfo
	entries  []vault.DotenvEntry
	selected []bool
	strip    bool
	attach   bool
}

// importDotenv asks for a .env file, parses it, and opens the import dialog
// to choose which keys to import into the vault.
func (a *app) importDotenv(name string) {
	if a.view.importBusy {
		return
	}
	win := a.win
	a.view.importGen++
	gen := a.view.importGen
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:          win,
			Title:           "Import .env",
			Message:         "Choose a .env file to import into " + name + ".",
			ButtonLabel:     "Choose",
			ShowHiddenFiles: true,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		path := paths[0]
		data, info, err := readFileSnapshot(path)
		var entries []vault.DotenvEntry
		if err == nil {
			entries, err = vault.ParseDotenv(data)
		}
		mygo.RunOnMain(func() {
			if a.win == nil || a.view.importBusy || a.view.importGen != gen || a.view.page != pageVault(name) {
				return
			}
			if err != nil {
				a.view.toast = "Import failed: " + err.Error()
				a.refresh()
				return
			}
			if len(entries) == 0 {
				a.view.toast = "No env found in " + shortPath(path)
				a.refresh()
				return
			}
			a.openImport(name, path, data, info, entries)
			if a.win != nil {
				a.win.Invalidate()
			}
		})
	}()
}

// openImport opens the selective import dialog for entries parsed from path.
// When only some entries look like secrets, those are pre-selected; otherwise
// all entries start selected.
func (a *app) openImport(name, path string, raw []byte, info os.FileInfo, entries []vault.DotenvEntry) {
	selected := make([]bool, len(entries))
	likely := 0
	for i, e := range entries {
		if vault.LikelySecret(e.Key, e.Value) {
			selected[i] = true
			likely++
		}
	}
	if likely == 0 {
		for i := range selected {
			selected[i] = true
		}
	}
	a.view.importing = importForm{
		open:     true,
		vault:    name,
		path:     path,
		raw:      raw,
		info:     info,
		entries:  entries,
		selected: selected,
		strip:    true,
		attach:   true,
	}
}

func (a *app) importDialog(c *ui.Context) {
	t := c.Theme()
	f := &a.view.importing
	busy := a.view.importBusy
	wasOpen := f.open
	open := f.open
	ui.Modal(c, &open, func() {
		count := 0
		for _, on := range f.selected {
			if on {
				count++
			}
		}
		partial := count > 0 && count < len(f.entries)
		ui.Column(c).Width(520).Gap(t.Space(3)).Shrink(1).MinHeight(0).Children(func() {
			ui.Column(c).Gap(t.Space(0.5)).Shrink(0).Children(func() {
				ui.Text(c, "Import into "+f.vault).FontSize(t.FontSize + 3).Bold()
				ui.Text(c, shortPath(f.path)).Font("monospace").FontSize(t.FontSize - 1).TextColor(t.TextMuted).SingleLine().Tooltip(f.path)
			})
			ui.Row(c).AlignItems(ui.Center).Gap(t.Space(2)).Shrink(0).Children(func() {
				ui.Text(c, fmt.Sprintf("%d of %d selected", count, len(f.entries))).FontSize(t.FontSize - 1).TextColor(t.TextMuted).Grow(1)
				if ui.Button(c, "All").Disabled(busy).Clicked() {
					for i := range f.selected {
						f.selected[i] = true
					}
				}
				if ui.Button(c, "Likely secrets").Disabled(busy).Clicked() {
					for i, e := range f.entries {
						f.selected[i] = vault.LikelySecret(e.Key, e.Value)
					}
				}
				if ui.Button(c, "None").Disabled(busy).Clicked() {
					for i := range f.selected {
						f.selected[i] = false
					}
				}
			})
			ui.Column(c).Shrink(1).MinHeight(0).Border(1, t.Border).Radius(t.Space(2)).Padding(t.Space(1), t.Space(3)).Children(func() {
				ui.Scroll(c.Key("entries")).Shrink(1).MinHeight(0).MaxHeight(260).Children(func() {
					ui.Column(c).Children(func() {
						for i, e := range f.entries {
							if i > 0 {
								divider(c)
							}
							ui.Row(c.Key(e.Key)).AlignItems(ui.Center).Gap(t.Space(2)).Padding(t.Space(1.5), 0).Children(func() {
								ui.Checkbox(c.Key("pick"), &f.selected[i], e.Key).Disabled(busy).Grow(1).MinWidth(0)
								if a.hasEnv(f.vault, e.Key) {
									ui.Text(c, "Replaces").FontSize(t.FontSize - 2).TextColor(t.Warning).
										Padding(1, t.Space(2)).Background(t.Text.Alpha(0.06)).Radius(t.Space(1)).Shrink(0)
								}
							})
						}
					})
				})
			})
			if partial {
				ui.Column(c).Gap(t.Space(2)).Shrink(0).Children(func() {
					ui.Checkbox(c.Key("strip"), &f.strip, "Remove imported keys from this .env file").Disabled(busy)
					ui.Checkbox(c.Key("attach"), &f.attach, "Attach this .env file to "+f.vault+" for the remaining config").Disabled(busy)
				})
			}
			ui.Row(c).Gap(t.Space(2)).Justify(ui.End).Margin(t.Space(1), 0, 0, 0).Shrink(0).Children(func() {
				if busy {
					ui.Spinner(c)
				}
				if ui.Button(c, "Cancel").Disabled(busy).Clicked() {
					open = false
				}
				label := "Import"
				if count > 0 {
					label = fmt.Sprintf("Import %d", count)
				}
				if primaryButton(c, label).Disabled(busy || count == 0).Clicked() {
					a.commitImport()
				}
			})
		})
	}).Label("Import into " + f.vault)
	// Ignore Escape or backdrop dismiss while an import commit is running;
	// otherwise clear plaintext bytes immediately on close.
	if wasOpen && !open && !a.view.importBusy {
		*f = importForm{}
	}
}

var errEnvFileChanged = errors.New("the .env file changed while the import dialog was open, so it was left untouched")

type importOutcome struct {
	err       error
	stripErr  error
	attachErr error
	refs      []string
}

func (a *app) commitImport() {
	f := &a.view.importing
	if a.view.importBusy {
		return
	}
	chosen := make(map[string]string)
	remove := make(map[string]bool)
	for i, e := range f.entries {
		if f.selected[i] {
			chosen[e.Key] = e.Value
			remove[e.Key] = true
		}
	}
	if len(chosen) == 0 {
		return
	}
	name, path, raw, info := f.vault, f.path, f.raw, f.info
	partial := len(chosen) < len(f.entries)
	strip, attach := partial && f.strip, partial && f.attach
	winWasNil := a.win == nil
	a.view.importBusy = true
	a.view.importGen++
	gen := a.view.importGen

	work := func() importOutcome {
		var res importOutcome
		if res.err = a.vaults.ImportValues(name, chosen); res.err != nil {
			return res
		}
		if !partial {
			res.refs = vaultsUsingEnvFile(a.vaults.Vaults(), path)
			return res
		}
		if strip {
			stripped, err := vault.StripDotenvKeys(raw, remove)
			if err != nil {
				res.stripErr = err
				return res
			}
			if err := rewriteUnchangedEnvFile(path, raw, info, stripped); err != nil {
				res.stripErr = err
				return res
			}
		}
		if attach {
			res.attachErr = a.vaults.SetEnvFile(name, path)
		}
		return res
	}
	finish := func(res importOutcome) {
		a.view.importBusy = false
		stale := (!winWasNil && a.win == nil) || a.view.importGen != gen
		if res.err != nil {
			if !stale {
				a.view.toast = "Import failed: " + res.err.Error()
			}
			if a.view.revealedVault == name {
				a.hideValues()
			}
			a.refresh()
			return
		}
		if stale {
			if a.view.revealedVault == name {
				a.hideValues()
			}
			a.refresh()
			return
		}
		a.view.importing = importForm{}
		if !partial {
			a.view.importedRaw, a.view.importedInfo, a.view.importedRefs = raw, info, res.refs
			a.imported(name, path, chosen)
			return
		}
		if a.view.revealed != nil && a.view.revealedVault == name {
			maps.Copy(a.view.revealed, chosen)
		}
		if res.stripErr != nil {
			a.view.toast = fmt.Sprintf("Imported %s, but %s was not modified: %v",
				plural(len(chosen), "env", "env"), shortPath(path), res.stripErr)
			a.refresh()
			return
		}
		if res.attachErr != nil {
			a.view.toast = fmt.Sprintf("Imported %s, but could not attach %s: %v",
				plural(len(chosen), "env", "env"), shortPath(path), res.attachErr)
			a.refresh()
			return
		}
		notes := []string{"Imported " + plural(len(chosen), "env", "env")}
		if strip {
			notes = append(notes, "removed from "+filepath.Base(path))
		}
		if attach {
			notes = append(notes, "attached to "+name)
		}
		a.view.toast = strings.Join(notes, ", ")
		if attach || a.view.envFile.path == path {
			a.inspectEnvFile(path)
		}
		a.refresh()
	}

	if winWasNil {
		finish(work())
		return
	}
	go func() {
		res := work()
		mygo.RunOnMain(func() { finish(res) })
	}()
}

// readFileSnapshot reads path and its os.FileInfo from the same open file
// descriptor so identity, mode and content are consistent.
func readFileSnapshot(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	return data, info, nil
}

// rewriteUnchangedEnvFile replaces path atomically only if it still refers to
// the same file with the same bytes captured in origInfo/origRaw. The temp
// file is written and synced while 0600, then identity, content and current
// permissions are re-checked right before chmod and rename.
func rewriteUnchangedEnvFile(path string, origRaw []byte, origInfo os.FileInfo, data []byte) error {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".gatelock-env-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	// Re-verify symlink target, file identity, bytes and current mode right
	// before committing the replacement.
	targetNow, err := filepath.EvalSymlinks(path)
	if err != nil {
		tmp.Close()
		return err
	}
	if filepath.Clean(targetNow) != filepath.Clean(target) {
		tmp.Close()
		return errEnvFileChanged
	}
	curRaw, curInfo, err := readFileSnapshot(target)
	if err != nil {
		tmp.Close()
		return err
	}
	if origInfo == nil || !os.SameFile(origInfo, curInfo) || !bytes.Equal(curRaw, origRaw) {
		tmp.Close()
		return errEnvFileChanged
	}
	if err := tmp.Chmod(curInfo.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

// imported takes in the values imported into the vault from the file at
// path: while the vault's values are shown, so are these, the new ones and
// those replaced alike; then it offers to delete the file.
func (a *app) imported(name, path string, values map[string]string) {
	v := &a.view
	if v.revealed != nil && v.revealedVault == name {
		maps.Copy(v.revealed, values)
	}
	v.imported, v.importedFrom, v.askRemove = slices.Sorted(maps.Keys(values)), path, true
	a.refresh()
}

// createForm is the New Vault dialog's.
type createForm struct {
	name, passphrase, confirm string
	generated                 bool
	keychain                  bool
	policy                    int
	ttl                       string
	err                       string
	busy                      bool
}

func (a *app) createDialog(c *ui.Context) {
	t := c.Theme()
	v := &a.view
	f := &v.create
	ui.Modal(c, &v.creating, func() {
		ui.Column(c).Width(520).Gap(t.Space(4)).Children(func() {
			ui.Text(c, "New Vault").FontSize(t.FontSize + 3).Bold()
			group(c, "General", func() {
				settingRow(c, "Name", "Lowercase letters, digits, '.', '_' and '-'.", func() {
					ui.TextInput(c.Key("name"), &f.name).Placeholder("prod-api").AutoFocus().Label("Name").Width(180)
				})
			})
			group(c, "Passphrase", func() {
				settingRow(c, "Passphrase", "Encrypts the vault's key. Keep it safe: it restores the vault without the Keychain.", func() {
					if !f.generated && ui.Button(c, "Generate").Clicked() {
						f.passphrase, f.generated = generatePassphrase(), true
					}
				})
				ui.Column(c).Gap(t.Space(2)).Padding(0, 0, t.Space(3), 0).Children(func() {
					if f.generated {
						ui.Row(c).Gap(t.Space(2)).AlignItems(ui.Center).Padding(t.Space(1), t.Space(2)).Background(t.Surface).Radius(t.Radius).Children(func() {
							ui.Text(c, f.passphrase).Font("monospace").Selectable().Grow(1)
							if iconButton(c, "copy", copyIcon, "Copy").Clicked() {
								mygo.Clipboard.WriteText(f.passphrase)
								v.toast = "Copied the passphrase"
							}
						})
						return
					}
					ui.TextInput(c.Key("pass"), &f.passphrase).Password().Placeholder("Passphrase").Label("Passphrase")
					ui.TextInput(c.Key("confirm"), &f.confirm).Password().Placeholder("Passphrase again").Label("Confirm Passphrase")
				})
				divider(c)
				settingRow(c, "Keep in the Keychain", "Unlock with Touch ID instead of typing it.", func() {
					toggle(c.Key("keychain"), &f.keychain).Label("Keep the passphrase in the Keychain")
				})
			})
			group(c, "Authorization", func() {
				policyRows(c, &f.policy, &f.ttl)
			})
			if f.err != "" {
				ui.Text(c, f.err).TextColor(t.Danger).Wrap()
			}
			ui.Row(c).Gap(t.Space(2)).Justify(ui.End).Margin(t.Space(1), 0, 0, 0).Children(func() {
				if f.busy {
					ui.Spinner(c)
				}
				if ui.Button(c, "Cancel").Clicked() {
					v.creating = false
				}
				if primaryButton(c, "Create").Disabled(f.busy).Clicked() {
					a.createVault()
				}
			})
		})
	})
}

func (a *app) createVault() {
	f := &a.view.create
	name := strings.TrimSpace(f.name)
	switch {
	case f.passphrase == "":
		f.err = "Choose a passphrase, or generate one."
		return
	case !f.generated && f.passphrase != f.confirm:
		f.err = "The passphrases differ."
		return
	}
	f.busy, f.err = true, ""
	passphrase, keychain, policy := []byte(f.passphrase), f.keychain, policyOf(f.policy, f.ttl)
	a.background(func() error {
		_, err := a.vaults.Create(name, passphrase, keychain, policy)
		return err
	}, func(err error) {
		f.busy = false
		if err != nil {
			f.err = err.Error()
			return
		}
		a.view.creating = false
		a.view.page = pageVault(name)
	})
}

// generatePassphrase returns 25 random letters and digits, 125 bits, in
// groups of five to read and type.
func generatePassphrase() string {
	text := strings.ToLower(rand.Text()) // 26 letters and digits, 130 bits
	var groups []string
	for i := 0; i+5 <= len(text); i += 5 {
		groups = append(groups, text[i:i+5])
	}
	return strings.Join(groups, "-")
}

// policyRows are the rows of a group choosing how long an authorization
// lasts.
func policyRows(c *ui.Context, mode *int, ttl *string) {
	settingRow(c, "Ask to authorize", "", func() {
		ui.Segmented(c.Key("policy"), mode, "Every Time", "Once a While", "Once a Session").Label("Ask to authorize")
	})
	if policies[*mode] == vault.TTL {
		divider(c)
		settingRow(c, "Each authorization lasts", "", func() {
			ui.Select(c.Key("ttl"), ttl, ttlLabels()).Label("Each authorization lasts").Width(130)
		})
	}
}

// settingsForm is the vault settings dialog's.
type settingsForm struct {
	name     string
	policy   int
	ttl      string
	keychain bool
	remote   bool
	// newPass is typed twice while changing.
	changing         bool
	newPass, confirm string
	busy             bool
}

// group is a box of settings rows under a heading, as macOS's System
// Settings groups them.
func group(c *ui.Context, heading string, rows func()) {
	t := c.Theme()
	ui.Column(c).Gap(t.Space(1.5)).Children(func() {
		ui.Text(c, heading).FontSize(t.FontSize-1).FontWeight(600).TextColor(t.TextMuted).Padding(0, t.Space(1))
		card(c, rows)
	})
}

// settingRow is a row of a group: what it sets, and what it means, at the
// left, and the controls control builds at the right.
func settingRow(c *ui.Context, label, description string, control func()) {
	t := c.Theme()
	ui.Row(c).AlignItems(ui.Center).Gap(t.Space(4)).Padding(t.Space(2.5), 0).Children(func() {
		ui.Column(c).Grow(1).MinWidth(0).Gap(t.Space(0.5)).Children(func() {
			ui.Text(c, label)
			if description != "" {
				ui.Text(c, description).FontSize(t.FontSize - 1).TextColor(t.TextMuted).Wrap()
			}
		})
		ui.Row(c).Shrink(0).Gap(t.Space(2)).AlignItems(ui.Center).Children(control)
	})
}

func divider(c *ui.Context) {
	ui.Box(c).Height(1).Shrink(0).Background(c.Theme().Border.Alpha(0.6))
}

func settingsFormOf(vt vault.Vault) settingsForm {
	f := settingsForm{name: vt.Name, keychain: vt.Keychain, remote: vt.Remote, ttl: ttls[1].label}
	for i, m := range policies {
		if m == vt.Policy.Mode {
			f.policy = i
		}
	}
	for _, t := range ttls {
		if t.d == vt.Policy.TTL {
			f.ttl = t.label
		}
	}
	return f
}

func (a *app) settingsDialog(c *ui.Context, vt vault.Vault) {
	t := c.Theme()
	v := &a.view
	f := &v.settings
	ui.Modal(c, &v.vaultSettings, func() {
		ui.Column(c).Width(520).Gap(t.Space(4)).Children(func() {
			ui.Row(c).Gap(t.Space(2)).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, lockIcon).Size(18, 18).TextColor(t.Accent)
				ui.Text(c, vt.Name).FontSize(t.FontSize + 3).Bold()
			})
			group(c, "General", func() {
				settingRow(c, "Name", "", func() {
					ui.TextInput(c.Key("name"), &f.name).Width(180).Label("Name")
					if ui.Button(c, "Rename").Disabled(f.name == vt.Name).Clicked() {
						if err := a.vaults.Rename(vt.Name, f.name); err != nil {
							v.toast = err.Error()
						} else {
							v.page = pageVault(f.name)
							a.refresh()
						}
					}
				})
				divider(c)
				settingRow(c, "Env file", "Plain-text defaults loaded before this vault's secrets (not encrypted or masked). Shell env and vault secrets override it.", func() {
					if ui.Button(c, "Choose…").Clicked() {
						a.chooseEnvFile(vt.Name)
					}
					if vt.EnvFile != "" && ui.Button(c, "Clear").Clicked() {
						a.report(a.vaults.SetEnvFile(vt.Name, ""))
						a.refresh()
					}
				})
				if vt.EnvFile != "" {
					ui.Row(c).Gap(t.Space(1.5)).AlignItems(ui.Center).Padding(t.Space(1), t.Space(2)).Margin(0, 0, t.Space(2.5), 0).
						Background(t.Surface).Radius(t.Radius).Children(func() {
						ui.Text(c, shortPath(vt.EnvFile)).Font("monospace").FontSize(t.FontSize-1).TextColor(t.TextMuted).
							SingleLine().Grow(1).MinWidth(0).Tooltip(vt.EnvFile)
						if iconButton(c, "copy-envfile", copyIcon, "Copy Path").Clicked() {
							mygo.Clipboard.WriteText(vt.EnvFile)
							v.toast = "Copied " + shortPath(vt.EnvFile)
						}
					})
				}
			})
			group(c, "Authorization", func() {
				mode, ttl := f.policy, f.ttl
				policyRows(c, &f.policy, &f.ttl)
				if mode != f.policy || ttl != f.ttl {
					// Changing the policy locks the vault.
					a.report(a.vaults.SetPolicy(vt.Name, policyOf(f.policy, f.ttl)))
					a.hideValues()
					a.refresh()
				}
				divider(c)
				_, paired := a.remote.paired()
				about := "Approve or deny the commands that ask in Telegram as well as at the Mac, with a reason the agent sees. Telegram is sent the command line."
				switch {
				case !paired:
					about = "Set Telegram up on the Setup page first."
				case !vt.Keychain:
					about = "Needs the passphrase kept in the Keychain."
				}
				settingRow(c, "Also ask in Telegram", about, func() {
					if toggle(c.Key("remote"), &f.remote).Label("Ask in Telegram too").Disabled(!paired || !vt.Keychain).Changed() {
						a.report(a.vaults.SetRemote(vt.Name, f.remote))
						a.refresh()
					}
				})
			})
			group(c, "Passphrase", func() {
				settingRow(c, "Keep in the Keychain", "Unlock with Touch ID instead of typing it. Turning it on asks for it once.", func() {
					if toggle(c.Key("keychain"), &f.keychain).Label("Keep the passphrase in the Keychain").Disabled(f.busy).Changed() {
						on := f.keychain
						f.busy = true
						a.background(func() error { return a.vaults.SetKeychain(context.Background(), vt.Name, on) }, func(err error) {
							f.busy = false
							if err != nil {
								f.keychain = !on
								a.report(err)
							}
						})
					}
				})
				divider(c)
				if !f.changing {
					settingRow(c, "Change passphrase", "It encrypts the vault's key, and restores the vault without the Keychain.", func() {
						if ui.Button(c, "Change…").Clicked() {
							f.changing = true
						}
					})
					return
				}
				ui.Column(c).Gap(t.Space(2)).Padding(t.Space(3), 0).Children(func() {
					ui.TextInput(c.Key("new-pass"), &f.newPass).Password().Placeholder("New passphrase").Label("New Passphrase").AutoFocus()
					ui.TextInput(c.Key("confirm"), &f.confirm).Password().Placeholder("New passphrase again").Label("Confirm New Passphrase")
					ui.Row(c).Gap(t.Space(2)).Justify(ui.End).Children(func() {
						if ui.Button(c, "Cancel").Disabled(f.busy).Clicked() {
							f.changing, f.newPass, f.confirm = false, "", ""
						}
						ready := f.newPass != "" && f.newPass == f.confirm && !f.busy
						if !primaryButton(c, "Change Passphrase").Disabled(!ready).Clicked() {
							return
						}
						pass := []byte(f.newPass)
						f.busy = true
						a.background(func() error { return a.vaults.ChangePassphrase(context.Background(), vt.Name, pass) }, func(err error) {
							f.busy = false
							switch {
							case errors.Is(err, vault.ErrKeychainStale):
								v.toast = "Passphrase changed, but the Keychain kept the old one: the next unlock asks for it once."
							case err != nil:
								a.report(err)
								return
							default:
								v.toast = "Passphrase changed"
							}
							f.changing, f.newPass, f.confirm = false, "", ""
						})
					})
				})
			})
			ui.Row(c).Justify(ui.End).Margin(t.Space(1), 0, 0, 0).Children(func() {
				if primaryButton(c, "Done").Clicked() {
					v.vaultSettings = false
				}
			})
		})
	})
}

// deleteDialog asks before deleting deleteVault, while deletingVault.
func (a *app) deleteDialog(c *ui.Context) {
	v := &a.view
	if !confirmDialog(c, &v.deletingVault, "Delete "+v.deleteVault+"?", "Its env and passphrase are deleted for good.", "Cancel", "Delete") {
		return
	}
	// Off the main thread: deleting waits for any question the user is
	// asked, which the main thread draws.
	name := v.deleteVault
	a.background(func() error { return a.vaults.Delete(context.Background(), name) }, func(err error) {
		if err != nil {
			v.toast = err.Error()
			return
		}
		if v.page == pageVault(name) {
			v.vaultSettings = false
			v.page = pageActivities
		}
	})
}

// --- Activities ---

func (a *app) activitiesPage(c *ui.Context) {
	t := c.Theme()
	v := &a.view
	subtitle := "Commands run through gatelock"
	if v.running > 0 {
		subtitle = plural(v.running, "running", "running") + " now"
	}
	var actions func()
	if len(v.activities) > v.running {
		actions = func() {
			if iconButton(c, "clear", trashIcon, "Clear Ended Activities…").Clicked() {
				v.clearing = true
			}
		}
	}
	a.header(c, activitiesIcon, "Activities", subtitle, actions)
	if confirmDialog(c, &v.clearing, "Clear ended activities?", "Their commands and output are deleted for good. Activities still running are kept.", "Cancel", "Clear") {
		a.clearActivities()
	}
	if confirmDialog(c, &v.deletingActivity, "Delete this activity?", "Its command and output are deleted for good.", "Cancel", "Delete") {
		a.deleteActivity(v.deleteActivity)
	}
	if len(v.activities) == 0 {
		ui.Column(c).Grow(1).Center().Gap(t.Space(2)).Children(func() {
			ui.Text(c, "No activities yet").FontSize(t.FontSize + 2).TextColor(t.TextMuted)
			ui.Text(c, "gatelock run <vault> -- <command>").Font("monospace").TextColor(t.TextMuted)
		})
		return
	}
	ui.Scroll(c.Key("list")).Grow(1).Children(func() {
		ui.Column(c).Padding(0, t.Space(3), t.Space(3), t.Space(3)).Children(func() {
			ui.Column(c).Shrink(0).Radius(t.Radius).Border(1, t.Border).Clip().Children(func() {
				for i, r := range v.activities {
					a.activityItem(c, r, i > 0)
				}
			})
		})
	})
}

// clearActivities removes the ended activities, and what the page kept of
// them.
func (a *app) clearActivities() {
	a.report(a.history.Clear())
	a.refresh()
	v := &a.view
	for id := range v.activityViews {
		if !slices.ContainsFunc(v.activities, func(r history.Activity) bool { return r.ID == id }) {
			delete(v.activityViews, id)
		}
	}
}

// deleteActivity removes an ended activity, and what the page kept of it.
func (a *app) deleteActivity(id string) {
	a.report(a.history.Delete(id))
	a.refresh()
	if !slices.ContainsFunc(a.view.activities, func(r history.Activity) bool { return r.ID == id }) {
		delete(a.view.activityViews, id)
	}
}

// activityView is an activity the user has opened: its output, which it
// keeps as it closes, to show while the panel shrinks, and the output's
// scroll, which follows the end unless the user scrolls up from it.
type activityView struct {
	open   bool
	output string
	scroll ui.ScrollState
}

// activityItem is an activity as a section of an accordion: a header
// saying what ran and how it went, which opens to show the output below
// it.
func (a *app) activityItem(c *ui.Context, r history.Activity, divided bool) {
	t := c.Theme()
	v := &a.view
	rv := v.activityViews[r.ID]
	if rv == nil {
		rv = &activityView{}
	}
	item := ui.Column(c.Key(r.ID)).Shrink(0)
	if divided {
		item.BorderWidth(1, 0, 0, 0).BorderColor(t.Border)
	}
	item.Children(func() {
		p := ui.CollapsibleBase(c, &rv.open)
		tr := p.Trigger.AlignItems(ui.Center).Gap(t.Space(3)).Padding(t.Space(2), t.Space(3))
		if tr.Hovered() {
			tr.Background(t.SurfaceHover)
		}
		tr.Children(func() {
			ui.Icon(c, chevronIcon).Size(12, 12).Shrink(0).TextColor(t.TextMuted).Rotate(90 * p.Progress())
			statusIcon(c, r)
			ui.Column(c).Grow(1).MinWidth(0).Gap(t.Space(0.5)).Children(func() {
				command := shell.Join(r.Argv)
				ui.Text(c, command).Font("monospace").SingleLine().Tooltip(command)
				ui.Row(c).MinWidth(0).AlignItems(ui.Center).Gap(t.Space(1)).Children(func() {
					about := r.Vault + "  ·  " + r.Cwd
					if r.Caller != "" {
						if mark, ok := agentMarks[r.Caller]; ok {
							ui.Image(c, mark).Size(12, 12).Shrink(0)
						}
						about = r.Caller + "  ·  " + about
					}
					ui.Text(c, about).MinWidth(0).FontSize(t.FontSize - 1).TextColor(t.TextMuted).SingleLine()
				})
				if r.Purpose != "" {
					ui.Text(c, "Reason given: "+r.Purpose).MinWidth(0).FontSize(t.FontSize - 1).TextColor(t.TextMuted).SingleLine().Tooltip(r.Purpose)
				}
				if r.Status == history.Denied && (r.DeniedBy != "" || r.DenyReason != "") {
					ui.Text(c, denial(r)).MinWidth(0).FontSize(t.FontSize - 1).TextColor(t.Danger).SingleLine().Tooltip(denial(r))
				}
			})
			ui.Text(c, when(r)).FontSize(t.FontSize - 1).TextColor(t.TextMuted).SingleLine()
			if !r.Status.Ended() {
				label := "Stop"
				if r.Status == history.Authorizing {
					label = "Cancel"
				}
				if iconButton(c, "stop", stopIcon, label).Clicked() {
					a.history.Stop(r.ID)
				}
			} else if iconButton(c, "delete", trashIcon, "Delete Activity…").Clicked() {
				v.deleteActivity, v.deletingActivity = r.ID, true
			}
		})
		if tr.Changed() && rv.open {
			if v.activityViews == nil {
				v.activityViews = map[string]*activityView{}
			}
			rv.scroll = ui.ScrollState{Y: math.MaxFloat32}
			v.activityViews[r.ID] = rv
			a.refresh()
		}
		p.Panel(func() {
			if rv.scroll.Y >= rv.scroll.MaxY {
				rv.scroll.Y = math.MaxFloat32
			}
			// Without the last newline, which would show as an empty line.
			out := strings.TrimSuffix(rv.output, "\n")
			if out == "" {
				out = "(no output)"
				if r.OutputNotRecorded {
					out = "(output not recorded)"
				}
			}
			ui.Scroll(c.Key("output")).TrackScroll(&rv.scroll).MaxHeight(280).Background(t.Background).Border(1, t.Border).Radius(t.Radius).Children(func() {
				ui.Text(c, out).Font("monospace").FontSize(t.FontSize-1).Selectable().Wrap().Padding(t.Space(2), t.Space(3))
			})
		}).Padding(t.Space(1.5), t.Space(3), t.Space(3), t.Space(9))
	})
}

// statusIcon shows an activity's status as an icon in its color: a lock
// with a ring rippling out while it waits for the user to authorize it, an
// arc going round while it runs, and for how it ended, a check, a cross, a
// warning sign, a stop, a ban or a question mark. With less motion, the
// ring and the arc stay still.
func statusIcon(c *ui.Context, r history.Activity) {
	t := c.Theme()
	color := statusColor(t, r)
	const size = 14
	box := ui.Box(c.Key("status")).Size(size, size).Shrink(0).Label(statusText(r)).Tooltip(statusText(r))
	still := c.Preferences().ReduceMotion
	// The ring and the arc move as the icon is painted again, without the
	// view built again.
	box.Draw(func(p *ui.Painter, rect ui.Rect) {
		cx, cy := rect.X+rect.W/2, rect.Y+rect.H/2
		// The icons' circle and stroke, from their 16-unit box.
		radius, width := float32(6.5*size/16), float32(1.3*size/16)
		var circle ui.Path
		switch r.Status {
		case history.Running:
			p.StrokePath(circle.Circle(cx, cy, radius), width, color.Alpha(0.25))
			turn := float32(0)
			if !still {
				turn = 360 * phase(p.Now(), time.Second)
				p.AnimationFrame()
			}
			p.Transform(ui.Rotation(turn), cx, cy, func() {
				p.StrokePath(circle.Reset().Circle(cx, cy, radius).Cap(ui.RoundCap).Trim(0, 0.3), width, color)
			})
			return
		case history.Authorizing:
			if !still {
				// Out to half again and gone in three quarters of 1.6s,
				// then still till it starts over.
				v := ui.CubicBezier(0, 0, 0.2, 1)(min(phase(p.Now(), 1600*time.Millisecond)/0.75, 1))
				p.StrokePath(circle.Circle(cx, cy, size/2*(1+0.5*v)), width, color.Alpha(0.5*(1-v)))
				p.AnimationFrame()
			}
		}
		p.Icon(statusGlyph(r), rect, color)
	})
}

// statusGlyph is the icon for an activity's status, other than running,
// which statusIcon draws itself.
func statusGlyph(r history.Activity) *ui.SVG {
	switch r.Status {
	case history.Authorizing:
		return lockIcon
	case history.Exited:
		if r.ExitCode == 0 {
			return succeededIcon
		}
		return exitedIcon
	case history.Failed:
		return failedIcon
	case history.Denied:
		return deniedIcon
	case history.Stopped:
		return stoppedIcon
	}
	return lostIcon
}

// phase is how far along a loop of period now is, from 0 to 1.
func phase(now time.Time, period time.Duration) float32 {
	return float32(now.UnixNano()%int64(period)) / float32(period)
}

func statusColor(t *ui.Theme, r history.Activity) ui.Color {
	switch r.Status {
	case history.Running, history.Authorizing:
		// Not the accent, too near the danger red to tell apart.
		return t.Warning
	case history.Exited:
		if r.ExitCode == 0 {
			return t.Success
		}
		return t.Danger
	case history.Failed:
		return t.Danger
	}
	return t.TextMuted
}

// statusText describes an activity's status in full, for the icon's tooltip.
func statusText(r history.Activity) string {
	switch r.Status {
	case history.Authorizing:
		return "Waiting for authorization"
	case history.Running:
		return "Running"
	case history.Exited:
		return fmt.Sprintf("Exited with %d", r.ExitCode)
	case history.Stopped:
		return "Stopped from Gatelock"
	case history.Denied:
		if r.DeniedBy != "" || r.DenyReason != "" {
			return denial(r)
		}
		return "Not authorized"
	case history.Failed:
		return "Could not be started"
	}
	return "Lost: gatelock run went away before it ended"
}

// denial says where an activity was denied, and why, as far as known.
func denial(r history.Activity) string {
	s := "Denied"
	if r.DeniedBy != "" {
		s += " in " + r.DeniedBy
	}
	if r.DenyReason != "" {
		s += ": " + r.DenyReason
	}
	return s
}

// when says when an activity started, and how long it took or has taken.
// An activity found lost on opening the history has no end, so how long it
// took is not known.
func when(r history.Activity) string {
	started := r.StartedAt.Local().Format("Jan 2 15:04")
	if r.StartedAt.Local().YearDay() == time.Now().YearDay() {
		started = r.StartedAt.Local().Format("15:04:05")
	}
	end := r.EndedAt
	if end.IsZero() {
		if r.Status.Ended() {
			return started
		}
		end = time.Now()
	}
	return started + "  ·  " + activityDuration(end.Sub(r.StartedAt))
}

func activityDuration(d time.Duration) string {
	d = d.Round(time.Second)
	if d < 24*time.Hour {
		return d.String()
	}

	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	minutes := d / time.Minute
	seconds := d - minutes*time.Minute
	return fmt.Sprintf("%dd%dh%dm%ds", days, hours, minutes, seconds/time.Second)
}
