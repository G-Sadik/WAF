pipeline {
    agent any
    environment {
        SCANNER_HOME = tool 'sonar'
    }
    stages {
        stage('clean') {
            steps {
                cleanWs()
            }
        }
        stage('code') {
            steps {
                git 'https://github.com/G-Sadik/WAF'
            }
        }
        stage('qat') {
            steps {
                withSonarQubeEnv('sonar') {
                    sh """$SCANNER_HOME/bin/sonar-scanner \
                    -Dsonar.projectName=waf \
                    -Dsonar.projectKey=waf"""
                }
            }
        }
        stage('dp-check') {
            steps {
                dependencyCheck additionalArguments: '--scan ./', odcInstallation: 'dp-check', nvdCredentialsId: 'nvd-key'
                dependencyCheckPublisher pattern: '**/dependency-check-report.xml'
            }
        }
        stage('image_build') {
            steps {
                sh 'docker build -t sadik18/waf:v1 .'
            }
        }
        stage('img_scan') {
            steps {
                sh 'trivy image sadik18/waf:v1'
            }
        }
        stage('img_push') {
            steps {
                script {
                    withDockerRegistry(credentialsId: 'dockerhub') {
                        sh 'docker push sadik18/waf:v1'
                    }
                }
            }
        }
        stage('deploy') {
            steps {
                sh '''
                    docker rm -f waf || true
                    docker run -d --name waf \
                      -p 5000:5000 \
                      -e ADMIN_USER=admin \
                      -e ADMIN_PASS=admin123 \
                      -e SECRET_KEY=waf_secret_key \
                      -v waf_data:/app/data \
                      sadik18/waf:v1
                '''
            }
        }
    }
}
