package deploy

import (
	"cmp"
	"context"
	"slices"

	"kedgr/internal/state"
)

const errUnitRemove Refusal = "the release is applied, but a service left from a higher per_server could not be removed; deploy again"

type unitKey struct {
	role string
	unit int
}

// surplusUnits inspects bound units of role above want and returns them highest unit first.
// A unit that is live with its bound ID, or already gone by name and ID, is carried so removeSurplusUnits deletes it and
// settles its claim after the barrier. Any other state refuses before anything changes.
func (c *Controller) surplusUnits(ctx context.Context, d *deployRun, bindings []state.Binding, role string, want int) ([]state.Binding, bool) {
	var surplus []state.Binding
	for _, b := range bindings {
		if b.Role == role && b.Unit > want {
			surplus = append(surplus, b)
		}
	}
	slices.SortFunc(surplus, func(a, b state.Binding) int { return cmp.Compare(b.Unit, a.Unit) })
	for _, b := range surplus {
		live, e := c.engine().InspectService(ctx, b.Name)
		if e != nil {
			gone, ge := c.boundServiceGone(ctx, b, e)
			if ge != nil || !gone {
				d.outcome.Err = "bound service unavailable"
				return nil, false
			}
			continue
		}
		if live.ID != b.ServiceID {
			d.outcome.Err = "bound service unavailable"
			return nil, false
		}
	}
	return surplus, true
}

// removeSurplusUnits deletes bound units left from a higher per_server, highest unit first, after the barrier and
// post-deploy commands. Each confirmed deletion drops its binding from the release and settles its claim; it stops at the
// first error so unremoved units stay bound.
func (c *Controller) removeSurplusUnits(ctx context.Context, d *deployRun) error {
	for _, b := range d.surplus {
		if err := c.deleteBoundService(ctx, state.Intent{Name: b.Name, ServiceID: b.ServiceID}); err != nil {
			return err
		}
		d.outcome.Release.Bindings = slices.DeleteFunc(slices.Clone(d.outcome.Release.Bindings), func(x state.Binding) bool {
			return x.App == b.App && x.Role == b.Role && x.Unit == b.Unit
		})
	}
	return nil
}
