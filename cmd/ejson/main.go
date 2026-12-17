package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/urfave/cli"
)

func main() {
	// Encryption is expensive. We'd rather burn cycles on many cores than wait.
	runtime.GOMAXPROCS(runtime.NumCPU())

	app := cli.NewApp()
	app.Flags = []cli.Flag{
		cli.StringFlag{
			Name:   "keydir, k",
			Value:  "/opt/ejson/keys",
			Usage:  "Directory containing EJSON keys",
			EnvVar: "EJSON_KEYDIR",
		},
	}
	app.Usage = "manage encrypted secrets using public key encryption"
	app.Version = version()
	app.Author = "Burke Libbey"
	app.Email = "burke.libbey@shopify.com"
	app.Commands = []cli.Command{
		{
			Name:      "encrypt",
			ShortName: "e",
			Usage:     "(re-)encrypt one or more EJSON files",
			Action: func(c *cli.Context) {
				if err := encryptAction(c.Args()); err != nil {
					fmt.Fprintln(os.Stderr, "Encryption failed:", err)
					os.Exit(1)
				}
			},
		},
		{
			Name:      "reencrypt",
			ShortName: "r",
			Usage:     "decrypt and re-encrypt one or more EJSON files, compacting v2 sessions or migrating to a new public key",
			Flags: []cli.Flag{
				cli.BoolFlag{
					Name:  "key-from-stdin",
					Usage: "Read the private key from STDIN",
				},
				cli.StringFlag{
					Name:  "to-public-key",
					Usage: "Replace _public_key with this v1 or v2 public key while re-encrypting",
				},
			},
			Action: func(c *cli.Context) {
				userSuppliedPrivateKey, err := readStdinKey(c.Bool("key-from-stdin"))
				if err != nil {
					fmt.Fprintln(os.Stderr, "Failed to read from stdin:", err)
					os.Exit(1)
				}
				if err := reencryptAction(c.Args(), c.GlobalString("keydir"), userSuppliedPrivateKey, c.String("to-public-key")); err != nil {
					fmt.Fprintln(os.Stderr, "Re-encryption failed:", err)
					os.Exit(1)
				}
			},
		},
		{
			Name:      "decrypt",
			ShortName: "d",
			Usage:     "decrypt an EJSON file",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "o",
					Usage: "write output to this file instead of stdout (on Unix, new files use mode 0600 before umask; existing permissions are unchanged)",
				},
				cli.BoolFlag{
					Name:  "key-from-stdin",
					Usage: "Read the private key from STDIN",
				},
			},
			Action: func(c *cli.Context) {
				userSuppliedPrivateKey, err := readStdinKey(c.Bool("key-from-stdin"))
				if err != nil {
					fmt.Fprintln(os.Stderr, "Failed to read from stdin:", err)
					os.Exit(1)
				}
				if err := decryptAction(c.Args(), c.GlobalString("keydir"), userSuppliedPrivateKey, c.String("o")); err != nil {
					fmt.Fprintln(os.Stderr, "Decryption failed:", err)
					os.Exit(1)
				}
			},
		},
		{
			Name:      "keygen",
			ShortName: "g",
			Usage:     "generate a new EJSON keypair",
			Flags: []cli.Flag{
				cli.BoolFlag{
					Name:  "write, w",
					Usage: "rather than printing both keys, print the public and write the private into the keydir",
				},
				cli.StringFlag{
					Name:  "scheme",
					Value: "v1",
					Usage: "key scheme to generate: v1 or v2",
				},
				cli.BoolFlag{
					Name:  "pqc",
					Usage: "generate a v2 post-quantum hybrid HPKE (MLKEM1024-P384) keypair",
				},
			},
			Action: func(c *cli.Context) {
				scheme := c.String("scheme")
				if c.Bool("pqc") {
					scheme = "v2"
				}
				if err := keygenAction(c.Args(), c.GlobalString("keydir"), c.Bool("write"), scheme); err != nil {
					fmt.Fprintln(os.Stderr, "Key generation failed:", err)
					os.Exit(1)
				}
			},
		},
	}
	if err := app.Run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "Unexpected failure:", err)
		os.Exit(1)
	}
}

func readStdinKey(fromStdin bool) (string, error) {
	if !fromStdin {
		return "", nil
	}
	stdinContent, err := io.ReadAll(os.Stdin)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(stdinContent)), nil
}
