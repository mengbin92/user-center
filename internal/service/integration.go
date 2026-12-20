package service

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/emptypb"

	usercv1 "github.com/mengbin92/user-center/api/usercenter/v1"
	"github.com/mengbin92/user-center/internal/biz"
)

// IntegrationService is the internal gRPC surface. The gRPC interceptor
// authenticates the integration client before any handler runs.
type IntegrationService struct {
	usercv1.UnimplementedIntegrationServiceServer
	uc *biz.IntegrationUsecase
}

func NewIntegrationService(uc *biz.IntegrationUsecase) *IntegrationService {
	return &IntegrationService{uc: uc}
}

// Usecase exposes the integration usecase to the gRPC auth interceptor.
func (s *IntegrationService) Usecase() *biz.IntegrationUsecase { return s.uc }

func (s *IntegrationService) ValidateSession(ctx context.Context, req *usercv1.ValidateSessionRequest) (*usercv1.ValidateSessionReply, error) {
	facts, user, err := s.uc.ValidateSession(ctx, req.GetSessionToken(), req.GetApplicationCode())
	if err != nil {
		if errors.Is(err, biz.ErrUnauthenticated) || errors.Is(err, biz.ErrSessionRevoked) {
			return &usercv1.ValidateSessionReply{Valid: false, Reason: "SESSION_INVALID"}, nil
		}
		return nil, err
	}
	return &usercv1.ValidateSessionReply{
		Valid: true,
		Session: &usercv1.SessionFacts{
			SessionId: facts.SessionID, UserId: id(facts.UserID),
			ApplicationCode: facts.ApplicationCode, Status: facts.Status,
			IdentityVersion: rev(facts.IdentityVersion),
			IssuedAt:        ts(facts.IssuedAt), ExpiresAt: ts(facts.ExpiresAt),
		},
		User: userProto(user),
	}, nil
}

func (s *IntegrationService) ValidateOIDCSession(ctx context.Context, req *usercv1.ValidateOIDCSessionRequest) (*usercv1.ValidateOIDCSessionReply, error) {
	// Invalid claim values must not bypass the client authorization check.
	userID, _ := biz.ParseID(req.GetSub(), "sub")
	version, _ := biz.ParseRevision(req.GetIdentityVersion(), "identity_version")
	if id(userID) != req.GetSub() || rev(version) != req.GetIdentityVersion() {
		userID = 0
	}
	active, err := s.uc.ValidateOIDCSession(ctx, req.GetClientId(), userID, version, req.GetSid(), req.GetGrantRef())
	if err != nil {
		return nil, err
	}
	return &usercv1.ValidateOIDCSessionReply{Active: active}, nil
}

func (s *IntegrationService) ValidateSubject(ctx context.Context, req *usercv1.ValidateSubjectRequest) (*usercv1.ValidateSubjectReply, error) {
	userID, err := parseIDField(req.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	enabled, status, version, err := s.uc.ValidateSubject(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &usercv1.ValidateSubjectReply{Enabled: enabled, Status: status, IdentityVersion: rev(version)}, nil
}

func (s *IntegrationService) GetUser(ctx context.Context, req *usercv1.IntegrationGetUserRequest) (*usercv1.IntegrationUserReply, error) {
	userID, err := parseIDField(req.GetUserId(), "user_id")
	if err != nil {
		return nil, err
	}
	u, err := s.uc.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &usercv1.IntegrationUserReply{User: userProto(u)}, nil
}

func (s *IntegrationService) BatchGetUsers(ctx context.Context, req *usercv1.BatchGetUsersRequest) (*usercv1.IntegrationUsersReply, error) {
	ids, err := parseIDs(req.GetUserIds(), "user_id")
	if err != nil {
		return nil, err
	}
	users, err := s.uc.BatchGetUsers(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := &usercv1.IntegrationUsersReply{}
	for _, u := range users {
		out.Items = append(out.Items, userProto(u))
	}
	return out, nil
}

func (s *IntegrationService) GetSessionAuthorization(ctx context.Context, req *usercv1.SessionAuthorizationRequest) (*usercv1.SessionAuthorizationReply, error) {
	grants, menus, policy, err := s.uc.SessionAuthorization(ctx, req.GetSessionToken(), req.GetApplicationCode())
	if err != nil {
		return nil, err
	}
	out := &usercv1.SessionAuthorizationReply{MenuKeys: menus, PolicyRevision: rev(policy)}
	out.Permissions = permissionSummaries(grants)
	return out, nil
}

func (s *IntegrationService) GetResourceAuthorization(ctx context.Context, req *usercv1.ResourceAuthorizationRequest) (*usercv1.ResourceAuthorizationReply, error) {
	var ownerID, resourceID int64
	var err error
	if req.GetObject() != nil && req.GetObject().GetOwnerUserId() != "" {
		ownerID, err = parseIDField(req.GetObject().GetOwnerUserId(), "owner_user_id")
		if err != nil {
			return nil, err
		}
	}
	if req.GetObject() != nil && req.GetObject().GetResourceId() != "" {
		resourceID, err = parseIDField(req.GetObject().GetResourceId(), "resource_id")
		if err != nil {
			return nil, err
		}
	}
	allowed, reason, scope, policy, validUntil, err := s.uc.ResourceAuthorization(ctx, req.GetSessionToken(), req.GetExecutionPoint(), req.GetOperation(), ownerID, resourceID)
	if err != nil {
		return nil, err
	}
	return &usercv1.ResourceAuthorizationReply{
		Allowed: allowed, Reason: reason, Scope: scopeProto(scope), PolicyRevision: rev(policy), ValidUntil: tptr(validUntil),
	}, nil
}

func (s *IntegrationService) RevokeSession(ctx context.Context, req *usercv1.IntegrationRevokeSessionRequest) (*emptypb.Empty, error) {
	if err := s.uc.RevokeSession(ctx, req.GetSessionToken(), req.GetSessionId(), req.GetReason()); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// --- internal gRPC login (V2.4 R7) ---

func grpcPeerInfo(ctx context.Context) (string, string) {
	ip := "grpc"
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
			ip = host
		} else {
			ip = p.Addr.String()
		}
	}
	return ip, "internal-grpc"
}

func integrationAuthReply(r *biz.IntegrationAuthResult) *usercv1.AuthenticateReply {
	out := &usercv1.AuthenticateReply{Status: r.Status, UserId: id(r.UserID)}
	if r.Status == "mfa_required" {
		out.ChallengeId = r.ChallengeID
		out.ChallengeExpiresAt = ts(r.ChallengeExpires)
		return out
	}
	out.SessionToken = r.SessionToken
	out.SessionId = r.SessionID
	out.SessionExpiresAt = ts(r.SessionExpires)
	return out
}

func (s *IntegrationService) Authenticate(ctx context.Context, req *usercv1.AuthenticateRequest) (*usercv1.AuthenticateReply, error) {
	ip, ua := grpcPeerInfo(ctx)
	result, err := s.uc.Authenticate(ctx, req.GetAppId(), req.GetUsername(), req.GetPassword(), ip, ua, req.GetRequestId())
	if err != nil {
		return nil, err
	}
	return integrationAuthReply(result), nil
}

func (s *IntegrationService) CompleteMFA(ctx context.Context, req *usercv1.IntegrationCompleteMFARequest) (*usercv1.AuthenticateReply, error) {
	ip, ua := grpcPeerInfo(ctx)
	result, err := s.uc.CompleteMFA(ctx, req.GetChallengeId(), req.GetCode(), ip, ua, "")
	if err != nil {
		return nil, err
	}
	return integrationAuthReply(result), nil
}
