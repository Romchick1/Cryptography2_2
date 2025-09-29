package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"io/ioutil"
	"math/big"
	"path/filepath"
	"strconv"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type RSAKeys struct {
	PublicKey  *rsa.PublicKey
	PrivateKey *rsa.PrivateKey
}

func main() {
	a := app.New()
	a.SetIcon(theme.ComputerIcon())
	w := a.NewWindow("RSA Encryption Tool")

	// Tabs
	tabs := container.NewAppTabs(
		container.NewTabItem("Prime Generator", primeGeneratorTab(w)),
		container.NewTabItem("RSA Encrypt/Decrypt", rsaTab(w)),
	)

	w.SetContent(tabs)
	w.Resize(fyne.NewSize(600, 500))
	w.ShowAndRun()
}

func primeGeneratorTab(w fyne.Window) fyne.CanvasObject {
	bitsPEntry := widget.NewEntry()
	bitsPEntry.SetPlaceHolder("Bit length for p (e.g., 1024)")

	bitsQEntry := widget.NewEntry()
	bitsQEntry.SetPlaceHolder("Bit length for q (e.g., 1024)")

	primePLabel := widget.NewLabel("Prime p: ")
	primeQLabel := widget.NewLabel("Prime q: ")

	generatePBtn := widget.NewButton("Generate p", func() {
		bitsStr := bitsPEntry.Text
		bits, err := strconv.Atoi(bitsStr)
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid bit length for p"), w)
			return
		}
		prime, err := rand.Prime(rand.Reader, bits)
		if err != nil {
			dialog.ShowError(err, w)
			return
		}
		primePLabel.SetText("Prime p: " + prime.String())
	})

	generateQBtn := widget.NewButton("Generate q", func() {
		bitsStr := bitsQEntry.Text
		bits, err := strconv.Atoi(bitsStr)
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid bit length for q"), w)
			return
		}
		prime, err := rand.Prime(rand.Reader, bits)
		if err != nil {
			dialog.ShowError(err, w)
			return
		}
		primeQLabel.SetText("Prime q: " + prime.String())
	})

	return container.NewVBox(
		widget.NewLabel("Prime Number Generator"),
		bitsPEntry,
		generatePBtn,
		primePLabel,
		layout.NewSpacer(),
		bitsQEntry,
		generateQBtn,
		primeQLabel,
	)
}

func rsaTab(w fyne.Window) fyne.CanvasObject {
	// Random key generation
	bitsEntry := widget.NewEntry()
	bitsEntry.SetPlaceHolder("Key bit length (e.g., 2048)")

	// Custom primes
	pEntry := widget.NewEntry()
	pEntry.SetPlaceHolder("Enter prime p")

	qEntry := widget.NewEntry()
	qEntry.SetPlaceHolder("Enter prime q")

	eEntry := widget.NewEntry()
	eEntry.SetText("65537") // Default e

	pubKeyLabel := widget.NewLabel("Public Key: ")
	privKeyLabel := widget.NewLabel("Private Key: ")

	var keys *RSAKeys
	var usePKCS1 bool

	pkcs1Check := widget.NewCheck("Use PKCS1v1.5 padding (for small keys)", func(b bool) {
		usePKCS1 = b
	})

	generateRandomBtn := widget.NewButton("Generate Random RSA Keys", func() {
		bitsStr := bitsEntry.Text
		bits, err := strconv.Atoi(bitsStr)
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid bit length"), w)
			return
		}
		privateKey, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			dialog.ShowError(err, w)
			return
		}
		keys = &RSAKeys{
			PublicKey:  &privateKey.PublicKey,
			PrivateKey: privateKey,
		}
		pubKeyLabel.SetText(fmt.Sprintf("Public Key: e=%d, n=%s", keys.PublicKey.E, keys.PublicKey.N.String()))
		privKeyLabel.SetText(fmt.Sprintf("Private Key: d=%s", keys.PrivateKey.D.String()))
	})

	generateCustomBtn := widget.NewButton("Generate Keys from Primes", func() {
		pStr := pEntry.Text
		qStr := qEntry.Text
		eStr := eEntry.Text

		p, ok := new(big.Int).SetString(pStr, 10)
		if !ok {
			dialog.ShowError(fmt.Errorf("invalid p"), w)
			return
		}
		q, ok := new(big.Int).SetString(qStr, 10)
		if !ok {
			dialog.ShowError(fmt.Errorf("invalid q"), w)
			return
		}
		e64, err := strconv.ParseInt(eStr, 10, 32)
		if err != nil {
			dialog.ShowError(fmt.Errorf("invalid e"), w)
			return
		}
		e := int(e64)

		privateKey := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{
				N: new(big.Int).Mul(p, q),
				E: e,
			},
			D:      new(big.Int),
			Primes: []*big.Int{p, q},
		}

		phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
		privateKey.D.ModInverse(big.NewInt(int64(e)), phi)

		if privateKey.D == nil {
			dialog.ShowError(fmt.Errorf("e is not coprime with phi(n)"), w)
			return
		}

		if err := privateKey.Validate(); err != nil {
			dialog.ShowError(err, w)
			return
		}

		keys = &RSAKeys{
			PublicKey:  &privateKey.PublicKey,
			PrivateKey: privateKey,
		}
		pubKeyLabel.SetText(fmt.Sprintf("Public Key: e=%d, n=%s", keys.PublicKey.E, keys.PublicKey.N.String()))
		privKeyLabel.SetText(fmt.Sprintf("Private Key: d=%s", keys.PrivateKey.D.String()))
	})

	// Input
	inputType := widget.NewRadioGroup([]string{"Text", "File"}, nil)
	inputType.SetSelected("Text")

	textEntry := widget.NewMultiLineEntry()
	textEntry.SetPlaceHolder("Enter text to encrypt/decrypt (or base64 for decrypt)")

	fileLabel := widget.NewLabel("No file selected")
	var filePath string

	selectFileBtn := widget.NewButton("Select File", func() {
		dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil || reader == nil {
				return
			}
			filePath = reader.URI().Path()
			fileLabel.SetText(fmt.Sprintf("Selected: %s", filepath.Base(filePath)))
		}, w)
	})

	// Output
	outputLabel := widget.NewLabel("Output: ")
	outputEntry := widget.NewMultiLineEntry()
	outputEntry.Disable()

	var lastOutput []byte // To save raw output

	encryptBtn := widget.NewButton("Encrypt", func() {
		if keys == nil {
			dialog.ShowError(fmt.Errorf("generate keys first"), w)
			return
		}
		var data []byte
		var err error
		if inputType.Selected == "Text" {
			data = []byte(textEntry.Text)
		} else {
			if filePath == "" {
				dialog.ShowError(fmt.Errorf("no file selected"), w)
				return
			}
			data, err = ioutil.ReadFile(filePath)
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
		}
		encrypted, err := hybridRSAEncrypt(keys.PublicKey, data, usePKCS1)
		if err != nil {
			dialog.ShowError(err, w)
			return
		}
		lastOutput = encrypted
		if inputType.Selected == "Text" {
			outputEntry.SetText(base64.StdEncoding.EncodeToString(encrypted))
			outputLabel.SetText("Encrypted Output (Base64):")
		} else {
			dialog.ShowFileSave(func(writer fyne.URIWriteCloser, err error) {
				if err != nil || writer == nil {
					return
				}
				defer writer.Close()
				_, err = writer.Write(encrypted)
				if err != nil {
					dialog.ShowError(err, w)
				} else {
					dialog.ShowInformation("Success", "Encrypted file saved", w)
				}
			}, w)
			outputEntry.SetText("")
			outputLabel.SetText("Output saved to file")
		}
	})

	decryptBtn := widget.NewButton("Decrypt", func() {
		if keys == nil {
			dialog.ShowError(fmt.Errorf("generate keys first"), w)
			return
		}
		var data []byte
		var err error
		if inputType.Selected == "Text" {
			base64Str := textEntry.Text
			data, err = base64.StdEncoding.DecodeString(base64Str)
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
		} else {
			if filePath == "" {
				dialog.ShowError(fmt.Errorf("no file selected"), w)
				return
			}
			data, err = ioutil.ReadFile(filePath)
			if err != nil {
				dialog.ShowError(err, w)
				return
			}
		}
		decrypted, err := hybridRSADecrypt(keys.PrivateKey, data, usePKCS1)
		if err != nil {
			dialog.ShowError(err, w)
			return
		}
		lastOutput = decrypted
		if inputType.Selected == "Text" {
			outputEntry.SetText(string(decrypted))
			outputLabel.SetText("Decrypted Output:")
		} else {
			dialog.ShowFileSave(func(writer fyne.URIWriteCloser, err error) {
				if err != nil || writer == nil {
					return
				}
				defer writer.Close()
				_, err = writer.Write(decrypted)
				if err != nil {
					dialog.ShowError(err, w)
				} else {
					dialog.ShowInformation("Success", "Decrypted file saved", w)
				}
			}, w)
			outputEntry.SetText("")
			outputLabel.SetText("Output saved to file")
		}
	})

	saveOutputBtn := widget.NewButton("Save Output", func() {
		if len(lastOutput) == 0 {
			dialog.ShowError(fmt.Errorf("no output to save"), w)
			return
		}
		dialog.ShowFileSave(func(writer fyne.URIWriteCloser, err error) {
			if err != nil || writer == nil {
				return
			}
			defer writer.Close()
			_, err = writer.Write(lastOutput)
			if err != nil {
				dialog.ShowError(err, w)
			}
		}, w)
	})

	keyGenContainer := container.NewVBox(
		widget.NewLabel("Random Key Generation"),
		bitsEntry,
		generateRandomBtn,
		layout.NewSpacer(),
		widget.NewLabel("Custom Primes Key Generation"),
		pEntry,
		qEntry,
		eEntry,
		generateCustomBtn,
		pkcs1Check,
		pubKeyLabel,
		privKeyLabel,
	)

	inputContainer := container.NewVBox(
		inputType,
		textEntry,
		container.NewHBox(selectFileBtn, fileLabel),
	)

	return container.NewVBox(
		keyGenContainer,
		layout.NewSpacer(),
		inputContainer,
		container.NewHBox(encryptBtn, decryptBtn),
		outputLabel,
		outputEntry,
		saveOutputBtn,
	)
}

// hybridRSAEncrypt uses hybrid encryption: AES for data, RSA for key
func hybridRSAEncrypt(pub *rsa.PublicKey, plaintext []byte, usePKCS1 bool) ([]byte, error) {
	symKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, symKey); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := aesgcm.Seal(nil, nonce, plaintext, nil)

	var encSymKey []byte
	if usePKCS1 {
		encSymKey, err = rsa.EncryptPKCS1v15(rand.Reader, pub, symKey)
	} else {
		hash := sha256.New()
		encSymKey, err = rsa.EncryptOAEP(hash, rand.Reader, pub, symKey, nil)
	}
	if err != nil {
		return nil, err
	}

	encSymLen := len(encSymKey)
	output := make([]byte, 2+encSymLen+len(nonce)+len(ciphertext))
	binary.BigEndian.PutUint16(output[0:2], uint16(encSymLen))
	copy(output[2:2+encSymLen], encSymKey)
	copy(output[2+encSymLen:2+encSymLen+len(nonce)], nonce)
	copy(output[2+encSymLen+len(nonce):], ciphertext)

	return output, nil
}

// hybridRSADecrypt decrypts hybrid encrypted data
func hybridRSADecrypt(priv *rsa.PrivateKey, input []byte, usePKCS1 bool) ([]byte, error) {
	if len(input) < 2 {
		return nil, fmt.Errorf("invalid input")
	}
	encSymLen := int(binary.BigEndian.Uint16(input[0:2]))
	if len(input) < 2+encSymLen {
		return nil, fmt.Errorf("invalid input")
	}
	encSymKey := input[2 : 2+encSymLen]
	pos := 2 + encSymLen

	var symKey []byte
	var err error
	if usePKCS1 {
		symKey, err = rsa.DecryptPKCS1v15(rand.Reader, priv, encSymKey)
	} else {
		hash := sha256.New()
		symKey, err = rsa.DecryptOAEP(hash, rand.Reader, priv, encSymKey, nil)
	}
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := aesgcm.NonceSize()
	if len(input) < pos+nonceSize {
		return nil, fmt.Errorf("invalid input")
	}
	nonce := input[pos : pos+nonceSize]
	pos += nonceSize

	ciphertext := input[pos:]

	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}
