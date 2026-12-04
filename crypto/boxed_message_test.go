package crypto

import (
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

func TestBoxedMessageRoundtripping(t *testing.T) {
	Convey("BoxedMessage", t, func() {
		pk := [32]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
		nonce := [24]byte{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
		wire := "EJ[1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:AgICAgICAgICAgICAgICAgICAgICAgIC:AwMD]"
		Convey("Dump", func() {
			bm := boxedMessage{
				SchemaVersion:   1,
				EncrypterPublic: pk,
				Nonce:           nonce,
				Box:             []byte{3, 3, 3},
			}
			So(string(bm.Dump()), ShouldEqual, wire)
		})
		Convey("Load", func() {
			bm := boxedMessage{}
			err := bm.Load([]byte(wire))
			So(err, ShouldBeNil)
			So(bm.EncrypterPublic, ShouldResemble, pk)
			So(bm.Nonce, ShouldResemble, nonce)
			So(bm.Box, ShouldResemble, []byte{3, 3, 3})
		})

		Convey("IsBoxedMessage", func() {
			So(IsBoxedMessage([]byte(wire)), ShouldBeTrue)
			So(IsBoxedMessage([]byte("nope")), ShouldBeFalse)
			So(IsBoxedMessage([]byte("EJ[]")), ShouldBeFalse)
			So(IsBoxedMessage([]byte("EJ[1:12345678901234567890123456789012345678901234:12345678901234567890123456789012:a]")), ShouldBeTrue) // we could be stricter than this.
			So(IsBoxedMessage([]byte("EJ[1:1234567890123456789012345678901234567890123!:12345678901234567890123456789012:a]")), ShouldBeFalse)
			So(IsBoxedMessage([]byte("EJ[1:not-a-box]")), ShouldBeFalse)
			So(IsBoxedMessage([]byte("EJ[2:0123456789abcdef0123456789abcdef:0:AAAA]")), ShouldBeTrue)
			So(IsHybridBoxedMessage([]byte(wire)), ShouldBeFalse)
			So(IsHybridBoxedMessage([]byte("EJ[02:0123456789abcdef0123456789abcdef:0:AAAA]")), ShouldBeFalse)
			So(IsHybridBoxedMessage([]byte("EJ[+2:0123456789abcdef0123456789abcdef:0:AAAA]")), ShouldBeFalse)
			So(IsHybridBoxedMessage([]byte("EJ[2:0123456789abcdef0123456789abcdef:0:not-b64!!]")), ShouldBeFalse)
			So(IsHybridBoxedMessage([]byte("EJ[2:0123456789abcdef0123456789abcdef:0:AA\nAA]")), ShouldBeFalse)
			for _, bad := range []string{
				"EJ[01:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:AgICAgICAgICAgICAgICAgICAgICAgIC:AwMD]",
				"EJ[+1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:AgICAgICAgICAgICAgICAgICAgICAgIC:AwMD]",
				"EJ[02:0123456789abcdef0123456789abcdef:0:AAAA]",
				"EJ[+2:0123456789abcdef0123456789abcdef:0:AAAA]",
				"EJ[-1:foo]",
				"EJ[0:foo]",
			} {
				_, err := BoxedMessageVersion([]byte(bad))
				So(err, ShouldNotBeNil)
			}
			var bm boxedMessage
			So(bm.Load([]byte("EJ[01:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:AgICAgICAgICAgICAgICAgICAgICAgIC:AwMD]")), ShouldNotBeNil)
		})
	})
}
