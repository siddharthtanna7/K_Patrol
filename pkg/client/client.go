package client

import (
    "path/filepath"
    "os"

    "k8s.io/client-go/kubernetes"
    "k8s.io/client-go/tools/clientcmd"
    "k8s.io/client-go/util/homedir"
    securityclient "github.com/openshift/client-go/security/clientset/versioned"
)

// GetClientset returns both Kubernetes and OpenShift clientsets
func GetClientset() (*kubernetes.Clientset, *securityclient.Clientset, error) {
    // Get kubeconfig path
    kubeconfig := os.Getenv("KUBECONFIG")
    if kubeconfig == "" {
        if home := homedir.HomeDir(); home != "" {
            kubeconfig = filepath.Join(home, ".kube", "config")
        }
    }

    // Build configuration from kubeconfig
    config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
    if err != nil {
        return nil, nil, err
    }

    // Create Kubernetes clientset
    k8sClient, err := kubernetes.NewForConfig(config)
    if err != nil {
        return nil, nil, err
    }

    // Create OpenShift clientset
    ocpClient, err := securityclient.NewForConfig(config)
    if err != nil {
        return nil, nil, err
    }

    return k8sClient, ocpClient, nil
}

