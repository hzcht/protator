package proxy

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/mxschmitt/playwright-go"
)

// browserPool lazily launches a single headless Chromium and uses it to fetch
// page text for the collector. Not all sites can be reached via plain HTTP, so
// the browser acts as the fallback fetcher.
type browserPool struct {
	headless bool
	timeout  time.Duration

	once    sync.Once
	pw      *playwright.Playwright
	browser playwright.Browser
	err     error
}

func newBrowserPool(headless bool, timeout time.Duration) *browserPool {
	return &browserPool{headless: headless, timeout: timeout}
}

// text returns the rendered page text for url, using the fallback browser.
func (b *browserPool) text(ctx context.Context, url string) (string, error) {
	// The launch is guarded by sync.Once; pages run concurrently, so one slow
	// page does not serialize every other browser fetch.
	b.once.Do(func() {
		pw, err := playwright.Run()
		if err != nil {
			b.err = err
			return
		}
		br, err := pw.Chromium.Launch(playwright.BrowserTypeLaunchOptions{
			Headless: playwright.Bool(b.headless),
			Args:     []string{"--disable-blink-features=AutomationControlled"},
		})
		if err != nil {
			_ = pw.Stop()
			b.err = err
			return
		}
		b.pw = pw
		b.browser = br
		log.Printf("collector: browser launched (headless=%v)", b.headless)
	})
	if b.err != nil {
		return "", b.err
	}

	ignoreHTTPS := true
	bctx, err := b.browser.NewContext(playwright.BrowserNewContextOptions{
		IgnoreHttpsErrors: &ignoreHTTPS,
	})
	if err != nil {
		return "", err
	}
	defer func() { _ = bctx.Close() }()

	page, err := bctx.NewPage()
	if err != nil {
		_ = bctx.Close()
		return "", err
	}

	ctx2, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()

	// The playwright calls block with no ctx of their own, so the only way to
	// bound them is b.timeout. Wait for both paths to finish before touching
	// page/bctx: returning early leaves the fetch goroutine writing content and
	// calling Close on objects this function has already deferred Close on.
	type result struct {
		content string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		// The send below must happen exactly once: it is buffered, and the
		// outer select falls back to the context deadline, but a panic that
		// skipped it would still cost a full timeout plus hide the cause.
		// Recover inside so a zero result is still delivered promptly.
		var r result
		func() {
			defer RecoverPanic("collector: browser fetch")
			_, gotoErr := page.Goto(url, playwright.PageGotoOptions{
				WaitUntil: playwright.WaitUntilStateDomcontentloaded,
				Timeout:   playwright.Float(float64(b.timeout / time.Millisecond)),
			})
			if gotoErr != nil {
				r.err = gotoErr
			} else {
				r.content, r.err = page.Content()
			}
		}()
		done <- r
	}()

	closePage := func() {
		_ = page.Close()
		_ = bctx.Close()
	}
	select {
	case r := <-done:
		closePage()
		return r.content, r.err
	case <-ctx2.Done():
		// Playwright's own deadline is b.timeout, which is exactly ctx2's
		// budget, so the goroutine is usually already returning. Reap it
		// before closing page/bctx so Close cannot race the fetch goroutine.
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case r := <-done:
			closePage()
			return r.content, r.err
		case <-timer.C:
			// The goroutine is wedged inside Playwright: leak this page and
			// context instead of closing objects it may still be using.
			return "", ctx2.Err()
		}
	}
}
