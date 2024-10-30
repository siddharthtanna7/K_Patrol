package config

import (
    "github.com/spf13/viper"
)

type Config struct {
    SensitivePermissions []PermissionRule `yaml:"sensitivePermissions"`
}

type PermissionRule struct {
    Name      string   `yaml:"name"`
    Resources []string `yaml:"resources"`
    Verbs     []string `yaml:"verbs"`
    Impact    string   `yaml:"impact"`
    ApiGroups []string `yaml:"apiGroups"`
    Exceptions struct {
        Users           []string `yaml:"users"`
        ServiceAccounts []string `yaml:"serviceAccounts"`
        Namespaces     []string `yaml:"namespaces"`
        Resources      []string `yaml:"resources"`
        Actions        []string `yaml:"actions"`
    } `yaml:"exceptions"`
}

func LoadConfig(configFile string) (*Config, error) {
    viper.SetConfigFile(configFile)
    if err := viper.ReadInConfig(); err != nil {
        return nil, err
    }

    var config Config
    if err := viper.Unmarshal(&config); err != nil {
        return nil, err
    }

    return &config, nil
}

