package hostupdate

import "context"

// transition runs under an exclusive host lock. Every callback is supplied
// by the local Kairos host, never by the discovered candidate.
type transition struct {
	observe  func() (Boot, error)
	eligible func(Release) error
	dryRun   func(context.Context, string) error
	save     func(Journal) error
	stage    func(context.Context, string) error
	reboot   func() error
}

func (t transition) prepare(ctx context.Context, current Journal, target Release) error {
	before, err := t.observe()
	if err != nil {
		return err
	}
	started, err := current.Begin(target, before)
	if err != nil {
		return err
	}
	if err = t.eligible(target); err != nil {
		return err
	}
	if err = t.dryRun(ctx, target.Image); err != nil {
		return err
	}
	if err = t.eligible(target); err != nil {
		return err
	}
	if err = t.save(started); err != nil {
		return err
	}
	if err = t.stage(ctx, target.Image); err != nil {
		return err
	}
	after, err := t.observe()
	if err != nil {
		return err
	}
	ready, err := started.Prepared(after.ID, after.SlotHash)
	if err != nil {
		return err
	}
	if err = t.save(ready); err != nil {
		return err
	}
	if err = t.eligible(target); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return t.reboot()
}
