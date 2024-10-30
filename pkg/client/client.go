package client

import (
    "flag"
    "os"
    "path/filepath"

    "k8s.io/client-go/kubernetes"
    "k8s.io/client-go/tools/clientcmd"
    securityv1 "github.com/openshift/api/security/v1"
    projectv1 "github.com/openshift/api/project/v1"
    userv1 "github.com/openshift/api/user/v1"
    oauthv1 "github.com/openshift/api/oauth/v1"
    openshiftclientset "github.com/openshift/client-go/security/clientset/versioned"
)

func GetClientset() (*kubernetes.Clientset, *openshiftclientset.Clientset, error) {
    var kubeconfig string
    if home := os.Getenv("HOME"); home != "" {
        kubeconfig = filepath.Join(home, ".kube", "config")
    }

    if envKubeConfig := os.Getenv("KUBECONFIG"); envKubeConfig != "" {
        kubeconfig = envKubeConfig
    }

    flag.StringVar(&kubeconfig, "kubeconfig", kubeconfig, "path to the kubeconfig file")
    flag.Parse()

    config, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
    if err != nil {
        return nil, nil, err
    }

    clientset, err := kubernetes.NewForConfig(config)
    if err != nil {
        return nil, nil, err
    }

    openshiftClient, err := openshiftclientset.NewForConfig(config)
    if err != nil {
        return nil, nil, err
    }

    return clientset, openshiftClient, nil
}

