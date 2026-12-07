package push

import (
	"fmt"
	"strings"
	"time"
)

// ObserverFunc 在每一个渠道完成一次实际推送后被调用。
// channel 为实现类型名（如 DingDingPusher），kind 为 markdown/text/raw。
type ObserverFunc func(channel, kind string, err error, duration time.Duration)

// Observer 由上层（Web 桥接层）注册，未注册时不产生任何开销。
var Observer ObserverFunc

func channelName(p interface{}) string {
	s := fmt.Sprintf("%T", p)
	s = strings.TrimPrefix(s, "*push.")
	s = strings.TrimPrefix(s, "push.")
	return s
}

func observe(p interface{}, kind string, started time.Time, err error) {
	if Observer == nil {
		return
	}
	Observer(channelName(p), kind, err, time.Since(started))
}
