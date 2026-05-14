package main

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var (
	supabaseURL        = os.Getenv("SUPABASE_URL")
	supabaseServiceKey = os.Getenv("SUPABASE_SERVICE_ROLE_KEY")
	jwtSecret          = []byte(os.Getenv("JWT_SECRET"))
)

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	FullName     string    `json:"full_name,omitempty"`
	AvatarURL    string    `json:"avatar_url,omitempty"`
	Bio          string    `json:"bio,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	Online       bool      `json:"online,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitempty"`
}

type Message struct {
	ID        string     `json:"id"`
	ChatID    string     `json:"chat_id"`
	SenderID  string     `json:"sender_id"`
	Content   string     `json:"content"`
	Type      string     `json:"type"`
	FileName  string     `json:"file_name,omitempty"`
	ReplyTo   *string    `json:"reply_to,omitempty"`
	Read      bool       `json:"read"`
	CreatedAt time.Time  `json:"created_at"`
	Reactions []Reaction `json:"reactions,omitempty"`
}

type Reaction struct {
	ID        string `json:"id"`
	MessageID string `json:"message_id"`
	UserID    string `json:"user_id"`
	Emoji     string `json:"emoji"`
}

type Chat struct {
	ID        string    `json:"id"`
	Partner   User      `json:"partner"`
	LastMsg   *Message  `json:"last_message,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func supabaseRequest(method, path string, body interface{}) (*http.Response, error) {
	url := supabaseURL + "/rest/v1" + path
	var reqBody []byte
	if body != nil {
		reqBody, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, url, bytes.NewBuffer(reqBody))
	req.Header.Set("apikey", supabaseServiceKey)
	req.Header.Set("Authorization", "Bearer "+supabaseServiceKey)
	req.Header.Set("Content-Type", "application/json")
	if method == "GET" {
		req.Header.Set("Prefer", "return=representation")
	}
	return http.DefaultClient.Do(req)
}

func getUserByID(userID string) (*User, error) {
	resp, err := supabaseRequest("GET", "/users?id=eq."+userID, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var users []User
	json.NewDecoder(resp.Body).Decode(&users)
	if len(users) == 0 {
		return nil, nil
	}
	return &users[0], nil
}

func getOnlineStatus(userID string) (bool, time.Time) {
	resp, _ := supabaseRequest("GET", "/online_status?user_id=eq."+userID, nil)
	if resp != nil {
		defer resp.Body.Close()
		var statuses []struct {
			UserID   string    `json:"user_id"`
			LastSeen time.Time `json:"last_seen"`
		}
		json.NewDecoder(resp.Body).Decode(&statuses)
		if len(statuses) > 0 {
			online := time.Since(statuses[0].LastSeen) < 30*time.Second
			return online, statuses[0].LastSeen
		}
	}
	return false, time.Time{}
}

func generateToken(userID string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": userID,
		"exp": time.Now().Add(72 * time.Hour).Unix(),
	})
	return token.SignedString(jwtSecret)
}

func authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		auth := c.GetHeader("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			c.AbortWithStatusJSON(401, gin.H{"error": "нет токена"})
			return
		}
		tokenStr := strings.TrimPrefix(auth, "Bearer ")
		token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
			return jwtSecret, nil
		})
		if err != nil || !token.Valid {
			c.AbortWithStatusJSON(401, gin.H{"error": "недействительный токен"})
			return
		}
		claims := token.Claims.(jwt.MapClaims)
		c.Set("user_id", claims["sub"])
		c.Next()
	}
}

func main() {
	r := gin.Default()
	r.Use(cors.New(cors.Config{
		AllowOrigins: []string{"*"},
		AllowMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders: []string{"Authorization", "Content-Type"},
	}))

	api := r.Group("/api")
	{
		api.POST("/auth/register", register)
		api.POST("/auth/login", login)
		api.POST("/online", updateOnline)

		secured := api.Group("", authMiddleware())
		{
			secured.GET("/chats", getChats)
			secured.POST("/chats", createChat)
			secured.GET("/messages/:chatId", getMessages)
			secured.POST("/messages", sendMessage)
			secured.DELETE("/messages/:id", deleteMessage)
			secured.POST("/reactions", toggleReaction)
			secured.PUT("/users/profile", updateProfile)
			secured.PUT("/users/avatar", updateAvatar)
			secured.GET("/users/search", searchUsers)
		}
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	log.Fatal(r.Run(":" + port))
}

func register(c *gin.Context) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
		FullName string `json:"full_name"`
	}
	if err := c.BindJSON(&input); err != nil {
		c.JSON(400, gin.H{"error": "неверный ввод"})
		return
	}

	// Проверка существования пользователя
	resp, _ := supabaseRequest("GET", "/users?username=eq."+input.Username, nil)
	if resp != nil {
		defer resp.Body.Close()
		var existing []User
		json.NewDecoder(resp.Body).Decode(&existing)
		if len(existing) > 0 {
			c.JSON(409, gin.H{"error": "пользователь уже существует"})
			return
		}
	}

	hash, _ := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	newUser := map[string]string{
		"username":      input.Username,
		"password_hash": string(hash),
		"full_name":     input.FullName,
	}
	resp, err := supabaseRequest("POST", "/users", newUser)
	if err != nil || resp.StatusCode != 201 {
		c.JSON(500, gin.H{"error": "ошибка регистрации"})
		return
	}
	defer resp.Body.Close()
	var created []User
	json.NewDecoder(resp.Body).Decode(&created)
	if len(created) == 0 {
		c.JSON(500, gin.H{"error": "пользователь не создан"})
		return
	}
	user := created[0]
	token, _ := generateToken(user.ID)
	c.JSON(201, gin.H{"user": user, "token": token})
}

func login(c *gin.Context) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.BindJSON(&input); err != nil {
		c.JSON(400, gin.H{"error": "неверный ввод"})
		return
	}
	resp, _ := supabaseRequest("GET", "/users?username=eq."+input.Username, nil)
	if resp == nil {
		c.JSON(500, gin.H{"error": "ошибка сервера"})
		return
	}
	defer resp.Body.Close()
	var users []User
	json.NewDecoder(resp.Body).Decode(&users)
	if len(users) == 0 || bcrypt.CompareHashAndPassword([]byte(users[0].PasswordHash), []byte(input.Password)) != nil {
		c.JSON(401, gin.H{"error": "неверные данные"})
		return
	}
	user := users[0]
	token, _ := generateToken(user.ID)
	c.JSON(200, gin.H{"user": user, "token": token})
}

func updateOnline(c *gin.Context) {
	var input struct {
		UserID string `json:"user_id"`
	}
	if err := c.BindJSON(&input); err != nil {
		return
	}
	supabaseRequest("POST", "/online_status", map[string]interface{}{
		"user_id":   input.UserID,
		"last_seen": time.Now().UTC().Format(time.RFC3339),
	})
	c.Status(200)
}

func getChats(c *gin.Context) {
	userID := c.GetString("user_id")
	resp, _ := supabaseRequest("GET", "/chats?or=(user1_id.eq."+userID+",user2_id.eq."+userID+")", nil)
	if resp == nil {
		c.JSON(500, gin.H{"error": "ошибка"})
		return
	}
	defer resp.Body.Close()
	var chats []struct {
		ID      string `json:"id"`
		User1ID string `json:"user1_id"`
		User2ID string `json:"user2_id"`
	}
	json.NewDecoder(resp.Body).Decode(&chats)

	result := make([]Chat, 0)
	for _, ch := range chats {
		partnerID := ch.User1ID
		if partnerID == userID {
			partnerID = ch.User2ID
		}
		partner, _ := getUserByID(partnerID)
		if partner == nil {
			continue
		}
		online, lastSeen := getOnlineStatus(partnerID)
		partner.Online = online
		partner.LastSeen = lastSeen

		msgResp, _ := supabaseRequest("GET", "/messages?chat_id=eq."+ch.ID+"&order=created_at.desc&limit=1", nil)
		var lastMsg *Message
		if msgResp != nil {
			defer msgResp.Body.Close()
			var msgs []Message
			json.NewDecoder(msgResp.Body).Decode(&msgs)
			if len(msgs) > 0 {
				lastMsg = &msgs[0]
			}
		}

		result = append(result, Chat{
			ID:      ch.ID,
			Partner: *partner,
			LastMsg: lastMsg,
		})
	}
	c.JSON(200, gin.H{"chats": result})
}

func createChat(c *gin.Context) {
	var input struct {
		User1ID string `json:"user1_id"`
		User2ID string `json:"user2_id"`
	}
	if err := c.BindJSON(&input); err != nil {
		c.JSON(400, gin.H{"error": "неверный ввод"})
		return
	}
	resp, _ := supabaseRequest("POST", "/chats", map[string]string{
		"user1_id": input.User1ID,
		"user2_id": input.User2ID,
	})
	if resp == nil {
		c.JSON(500, gin.H{"error": "ошибка создания чата"})
		return
	}
	defer resp.Body.Close()
	var created []struct{ ID string }
	json.NewDecoder(resp.Body).Decode(&created)
	if len(created) == 0 {
		c.JSON(500, gin.H{"error": "чат не создан"})
		return
	}
	c.JSON(201, gin.H{"chat": Chat{ID: created[0].ID}})
}

func getMessages(c *gin.Context) {
	chatID := c.Param("chatId")
	resp, _ := supabaseRequest("GET", "/messages?chat_id=eq."+chatID+"&order=created_at.asc", nil)
	if resp == nil {
		c.JSON(500, gin.H{"error": "ошибка"})
		return
	}
	defer resp.Body.Close()
	var msgs []Message
	json.NewDecoder(resp.Body).Decode(&msgs)
	for i := range msgs {
		reactResp, _ := supabaseRequest("GET", "/reactions?message_id=eq."+msgs[i].ID, nil)
		if reactResp != nil {
			defer reactResp.Body.Close()
			var reacts []Reaction
			json.NewDecoder(reactResp.Body).Decode(&reacts)
			msgs[i].Reactions = reacts
		}
	}
	c.JSON(200, gin.H{"messages": msgs})
}

func sendMessage(c *gin.Context) {
	var msg Message
	if err := c.BindJSON(&msg); err != nil {
		c.JSON(400, gin.H{"error": "неверный ввод"})
		return
	}
	msg.SenderID = c.GetString("user_id")
	msg.CreatedAt = time.Now().UTC()

	messageData := map[string]interface{}{
		"chat_id":    msg.ChatID,
		"sender_id":  msg.SenderID,
		"content":    msg.Content,
		"type":       msg.Type,
		"created_at": msg.CreatedAt.Format(time.RFC3339),
	}
	if msg.ReplyTo != nil {
		messageData["reply_to"] = *msg.ReplyTo
	}
	if msg.FileName != "" {
		messageData["file_name"] = msg.FileName
	}

	resp, _ := supabaseRequest("POST", "/messages", messageData)
	if resp == nil {
		c.JSON(500, gin.H{"error": "ошибка отправки"})
		return
	}
	defer resp.Body.Close()
	var created []Message
	json.NewDecoder(resp.Body).Decode(&created)
	if len(created) == 0 {
		c.JSON(500, gin.H{"error": "сообщение не отправлено"})
		return
	}
	c.JSON(201, gin.H{"message": created[0]})
}

func deleteMessage(c *gin.Context) {
	msgID := c.Param("id")
	supabaseRequest("DELETE", "/messages?id=eq."+msgID, nil)
	c.Status(200)
}

func toggleReaction(c *gin.Context) {
	var input struct {
		MessageID string `json:"message_id"`
		Emoji     string `json:"emoji"`
	}
	c.BindJSON(&input)
	userID := c.GetString("user_id")
	resp, _ := supabaseRequest("GET", "/reactions?message_id=eq."+input.MessageID+"&user_id=eq."+userID+"&emoji=eq."+input.Emoji, nil)
	if resp != nil {
		defer resp.Body.Close()
		var existing []Reaction
		json.NewDecoder(resp.Body).Decode(&existing)
		if len(existing) > 0 {
			supabaseRequest("DELETE", "/reactions?id=eq."+existing[0].ID, nil)
		} else {
			supabaseRequest("POST", "/reactions", Reaction{
				MessageID: input.MessageID,
				UserID:    userID,
				Emoji:     input.Emoji,
			})
		}
	}
	c.Status(200)
}

func updateProfile(c *gin.Context) {
	var input struct {
		FullName string `json:"full_name"`
		Bio      string `json:"bio"`
	}
	c.BindJSON(&input)
	userID := c.GetString("user_id")
	supabaseRequest("PATCH", "/users?id=eq."+userID, map[string]string{
		"full_name": input.FullName,
		"bio":       input.Bio,
	})
	c.Status(200)
}

func updateAvatar(c *gin.Context) {
	var input struct {
		AvatarURL string `json:"avatar_url"`
	}
	c.BindJSON(&input)
	userID := c.GetString("user_id")
	supabaseRequest("PATCH", "/users?id=eq."+userID, map[string]string{
		"avatar_url": input.AvatarURL,
	})
	c.Status(200)
}

func searchUsers(c *gin.Context) {
	query := c.Query("q")
	userID := c.GetString("user_id")
	resp, _ := supabaseRequest("GET", "/users?or=(username.ilike.*"+query+"*,full_name.ilike.*"+query+"*)&id=neq."+userID, nil)
	if resp == nil {
		c.JSON(200, []User{})
		return
	}
	defer resp.Body.Close()
	var users []User
	json.NewDecoder(resp.Body).Decode(&users)
	c.JSON(200, users)
}
