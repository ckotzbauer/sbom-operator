package kubernetes

import (
	"github.com/ckotzbauer/libk8soci/pkg/oci"
	parser "github.com/novln/docker-parser"
	"github.com/sirupsen/logrus"
)

func ApplyProxyRegistry(img *oci.RegistryImage, log bool, registryProxyMap map[string]string) error {
	imageRef, err := parser.Parse(img.ImageID)
	if err != nil {
		logrus.WithError(err).Errorf("Could not parse image %s", img.ImageID)
		return err
	}

	for registryToReplace, proxyRegistry := range registryProxyMap {
		if imageRef.Registry() == registryToReplace {
			img.ImageID = proxyRegistry + "/" + imageRef.Name()
			img.Image = img.ImageID
			if log {
				logrus.Debugf("Applied Registry-Proxy %s", img.ImageID)
			}

			break
		}
	}

	return nil
}
